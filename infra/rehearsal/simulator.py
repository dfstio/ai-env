"""AWS for the rehearsal: Moto, and in front of it what Moto lacks. It answers on 127.0.0.1 alone and keeps everything in memory.

What stands here beside Moto is listed in README.md; each part says what it does instead of AWS."""

import collections
import contextlib
import io
import json
import os
import re
import threading
import time
import urllib.parse
import uuid

os.environ.setdefault("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")

from moto.backends import get_backend
from moto.moto_api._internal import moto_api_backend
from moto.server import DomainDispatcherApplication, create_backend_app
from werkzeug.serving import WSGIRequestHandler, make_server

ACCOUNT, REGION = "123456789012", "eu-central-1"


def refusal(status, code, message):
    """As EC2 writes it."""
    return status, [("Content-Type", "text/xml")], f"<Response><Errors><Error><Code>{code}</Code><Message>{message}</Message></Error></Errors><RequestID>1</RequestID></Response>".encode()


class CloudControl:
    """The two resources of MicroVMs, which the provider aws-native makes through Cloud Control: made at once, never failing."""

    KINDS = {
        "AWS::Lambda::MicrovmImage": ("microvm-image", "ImageArn", {"State": "CREATED", "LatestActiveImageVersion": "1.0", "LatestFailedImageVersion": ""}),
        "AWS::Lambda::NetworkConnector": ("network-connector", "Arn", {"State": "ACTIVE"}),
    }

    def __init__(self):
        self.resources, self.requests = {}, {}

    def event(self, operation, kind, identifier, status="SUCCESS", **more):
        token = str(uuid.uuid4())
        self.requests[token] = {"TypeName": kind, "Identifier": identifier, "RequestToken": token, "Operation": operation, "OperationStatus": status, "EventTime": time.time(), **more}
        return 200, {"ProgressEvent": self.requests[token]}

    def answer(self, call, body):
        if call == "GetResourceRequestStatus":
            return 200, {"ProgressEvent": self.requests[body["RequestToken"]]}
        kind = body["TypeName"]
        if kind not in self.KINDS:
            return 400, {"__type": "TypeNotFoundException", "message": f"{kind} is not in the rehearsal"}
        name, arn, more = self.KINDS[kind]
        if call == "CreateResource":
            wanted = json.loads(body["DesiredState"])
            identifier = f"arn:aws:lambda:{REGION}:{ACCOUNT}:{name}:{wanted['Name']}"
            if (kind, identifier) in self.resources:
                return self.event("CREATE", kind, identifier, "FAILED", ErrorCode="AlreadyExists", StatusMessage=f"{identifier} already exists")
            self.resources[kind, identifier] = {**wanted, **more, arn: identifier}
            return self.event("CREATE", kind, identifier)
        identifier = body["Identifier"]
        found = self.resources.get((kind, identifier))
        if found is None:
            return 400, {"__type": "ResourceNotFoundException", "message": f"{identifier} was not found"}
        if call == "GetResource":
            return 200, {"TypeName": kind, "ResourceDescription": {"Identifier": identifier, "Properties": json.dumps(found)}}
        if call == "DeleteResource":
            del self.resources[kind, identifier]
            return self.event("DELETE", kind, identifier)
        if call == "UpdateResource":
            for change in json.loads(body["PatchDocument"]):
                *way, last = [part.replace("~1", "/").replace("~0", "~") for part in change["path"].split("/")[1:]]
                at = found
                for part in way:
                    at = at[int(part)] if isinstance(at, list) else at[part]
                if change["op"] == "remove":
                    del at[int(last) if isinstance(at, list) else last]
                elif isinstance(at, list) and change["op"] == "add":
                    at.insert(len(at) if last == "-" else int(last), change["value"])
                else:
                    at[int(last) if isinstance(at, list) else last] = change["value"]
            return self.event("UPDATE", kind, identifier)
        return 400, {"__type": "ValidationException", "message": f"{call} is not in the rehearsal"}


class Budgets:
    """Who hears of a budget, and its tags: Moto takes both with the budget and has no answer to the questions for them. And its change."""

    CALLS = ("DescribeSubscribersForNotification", "ListTagsForResource", "UpdateBudget")

    def __init__(self):
        self.subscribers, self.tags = {}, {}

    def hear(self, call, body):
        if call == "CreateBudget":
            self.tags[body["Budget"]["BudgetName"]] = body.get("ResourceTags", [])
            for one in body.get("NotificationsWithSubscribers", []):
                self.keep(body["Budget"]["BudgetName"], one["Notification"], one["Subscribers"])
        elif call == "CreateNotification":
            self.keep(body["BudgetName"], body["Notification"], body["Subscribers"])

    def keep(self, budget, notification, subscribers):
        self.subscribers[self.key(budget, notification)] = subscribers

    @staticmethod
    def key(budget, n):
        return budget, n["NotificationType"], n["ComparisonOperator"], float(n["Threshold"]), n.get("ThresholdType", "PERCENTAGE")

    def answer(self, call, body):
        if call == "ListTagsForResource":
            return 200, {"ResourceTags": self.tags.get(body["ResourceARN"].split("/")[-1], [])}
        if call == "UpdateBudget":
            budgets, new = get_backend("budgets")[ACCOUNT]["aws"].budgets[ACCOUNT], body["NewBudget"]
            old = budgets[new["BudgetName"]]
            budgets[new["BudgetName"]] = type(old)(new, [])
            budgets[new["BudgetName"]].notifications = old.notifications
            return 200, {}
        return 200, {"Subscribers": self.subscribers.get(self.key(body["BudgetName"], body["Notification"]), [])}


def subnet_of_association(body):
    """DescribeSubnets by the id of a subnet's IPv6 block, which Moto cannot look for: asked by the subnet's own id instead."""
    form = urllib.parse.parse_qs(body.decode())
    for key, (value,) in form.items():
        if value == "ipv6-cidr-block-association.association-id":
            wanted = form[key.replace(".Name", ".Value.1")][0]
            subnets = get_backend("ec2")[ACCOUNT][REGION].describe_subnets()
            found = [s.id for s in subnets if wanted in s.ipv6_cidr_block_associations]
            form[key], form[key.replace(".Name", ".Value.1")] = ["subnet-id"], found or ["subnet-none"]
    return urllib.parse.urlencode({k: v[0] for k, v in form.items()}).encode()


# The state of a subnet's IPv6 block, which Moto writes as its own structure: {'State': 'associated'}.
BLOCK_STATE = re.compile(rb"\{(?:'|&\w+;|&#\w+;)State(?:'|&\w+;|&#\w+;): (?:'|&\w+;|&#\w+;)([a-z]+)(?:'|&\w+;|&#\w+;)\}")


def tag_dhcp_options(body, content):
    """CreateDhcpOptions with tags, which Moto forgets."""
    form = urllib.parse.parse_qs(body.decode())
    tags = {value[0]: form[key.replace(".Key", ".Value")][0] for key, value in form.items() if re.fullmatch(r"TagSpecification\.1\.Tag\.\d+\.Key", key)}
    made = re.search(rb"dopt-[0-9a-f]+", content)[0].decode()
    get_backend("ec2")[ACCOUNT][REGION].create_tags([made], tags)


# A server without a public address: Moto writes an empty one, and the provider takes that for an address.
NO_ADDRESS = re.compile(rb"<association\s*/>|<association>\s*</association>")


def complete_server(body, content):
    """RunInstances: Moto takes only the number of the IPv6 addresses, keeps the server's addresses after its end, and does not
    say the security groups of its network interface for the server."""
    if made := re.search(rb"<instanceId>(i-[0-9a-f]+)", content):
        server = get_backend("ec2")[ACCOUNT][REGION].get_instance(made[1].decode())
        interface = server.nics[0]
        server.security_groups = list(interface.group_set)
        interface.ipv6_addresses = [value[0] for key, value in urllib.parse.parse_qs(body.decode()).items() if key.endswith(".Ipv6Address")]
        interface.delete_on_termination = True


def as_json(answer):
    return f"{answer[0]} -", [("Content-Type", "application/x-amz-json-1.1")], json.dumps(answer[1]).encode()


def backend(service):
    """Moto's own application for a service, which says it here when it does not know a call."""
    app = create_backend_app(service)
    app.config["PROPAGATE_EXCEPTIONS"] = True
    return app


class Quiet(WSGIRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_request(self, *_):
        pass


class Simulator:
    """`url` is where it answers. `calls` counts what was asked, `refused` holds each refusal but a GET's 404, `strays` each way to somewhere else.
    `hold` and `forbid` name a call: the next one of it is done and not answered until `go_on`, or is refused. Moto has one memory
    for all of them: a new one starts with an empty account, and the one before it is over."""

    def __init__(self):
        moto_api_backend.reset()
        self.moto = DomainDispatcherApplication(backend)
        self.cloud_control, self.budgets = CloudControl(), Budgets()
        self.calls, self.refused, self.strays = collections.Counter(), [], []
        self.hold, self.held, self.go_on, self.forbid = None, threading.Event(), threading.Event(), None
        server = make_server("127.0.0.1", 0, self.serve, threaded=True, request_handler=Quiet)
        self.url = f"http://127.0.0.1:{server.server_port}"
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def serve(self, environ, start):
        # The programs get this address as their proxy too: whoever asks for another host ends here.
        where = environ.get("RAW_URI") or environ.get("REQUEST_URI") or environ["PATH_INFO"]
        if environ["REQUEST_METHOD"] == "CONNECT" or (where.startswith("http") and "127.0.0.1" not in where):
            self.strays.append(f"{environ['REQUEST_METHOD']} {where}")
            start("403 Forbidden", [("Content-Length", "0")])
            return [b""]
        size = int(environ.get("CONTENT_LENGTH") or 0)
        body = environ["wsgi.input"].read(size) if size else b""
        target, call = environ.get("HTTP_X_AMZ_TARGET", ""), self.name(environ, body)
        self.calls[call] += 1
        if self.forbid == call:
            self.forbid = None
            status, headers, content = refusal("403 Forbidden", "UnauthorizedOperation", "You are not authorized to perform this operation.")
        elif target.startswith("CloudApiService."):
            status, headers, content = as_json(self.cloud_control.answer(call, json.loads(body)))
        elif target.startswith("AWSBudgetServiceGateway.") and call in Budgets.CALLS:
            status, headers, content = as_json(self.budgets.answer(call, json.loads(body)))
        else:
            if target.startswith("AWSBudgetServiceGateway."):
                self.budgets.hear(call, json.loads(body))
            if call == "DescribeSubnets":
                body = subnet_of_association(body)
            try:
                status, headers, content = self.ask_moto(environ, body)
                if call == "CreateDhcpOptions":
                    tag_dhcp_options(body, content)
                if call == "RunInstances":
                    complete_server(body, content)
                if "Subnet" in call:
                    content = BLOCK_STATE.sub(rb"\1", content)
                if "Instances" in call:
                    content = NO_ADDRESS.sub(b"", content)
            except Exception as e:
                # A refusal that no provider asks again after.
                if str(e) == "IP already in use":
                    status, headers, content = refusal("400 Bad Request", "InvalidIPAddress.InUse", "The address is in use.")
                else:
                    status, headers, content = as_json((400, {"__type": "NotInTheRehearsal", "message": f"Moto: {e!r}"}))
        # A provider asks for many things that a bucket may not have.
        if status[0] in "45" and not (call.startswith("GET ") and status.startswith("404")):
            self.refused.append(f"{call}: {status[:3]} {re.sub(r'\s+', ' ', content.decode(errors='replace'))[:400]}")
        if self.hold == call:
            self.hold = None
            self.held.set()
            self.go_on.wait(600)
        start(status, [(k, v) for k, v in headers if k.lower() not in ("content-length", "connection")] + [("Content-Length", str(len(content)))])
        return [content]

    def name(self, environ, body):
        """The call's name: of the JSON and the query services, and for the others method and path."""
        if target := environ.get("HTTP_X_AMZ_TARGET"):
            return target.split(".")[-1]
        if (environ.get("CONTENT_TYPE") or "").startswith("application/x-www-form-urlencoded"):
            return urllib.parse.parse_qs(body.decode(errors="replace")).get("Action", ["?"])[0]
        return f"{environ['REQUEST_METHOD']} {environ['PATH_INFO']}{'?' + environ['QUERY_STRING'] if environ.get('QUERY_STRING') else ''}"

    def ask_moto(self, environ, body):
        environ["wsgi.input"], environ["CONTENT_LENGTH"] = io.BytesIO(body), str(len(body))
        said = {}

        def start(status, headers, _=None):
            said.update(status=status, headers=headers)
            return lambda _: None

        answer = self.moto(environ, start)
        content = b"".join(answer)
        with contextlib.suppress(AttributeError):
            answer.close()
        return said["status"], said["headers"], content
