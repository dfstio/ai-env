# The rehearsal of a deploy

It deploys the stack with the real Pulumi and its two real providers to a simulated AWS, before anybody deploys it to the real
one. `make infra-plans` shows what the program wants, with imitations of the providers. This shows what the providers make of it:
which fields they add, which changes replace a resource, and whether a deploy that was cut off goes on.

```sh
make infra-rehearsal
```

It needs Docker on an arm64 machine, some gigabytes for the image, and no key. `make infra-rehearsal-files` only puts the folder
together, `target/infra-rehearsal`, for a machine elsewhere: `sh job.sh` there does the rest. While it deploys it has no network:
the simulated AWS answers on 127.0.0.1, and whoever asks for another host fails the run.

## What it does

| Part | What happens in it |
|---|---|
| `way` | The live stack is made as it was made: by the program of its first relay, then by the one of its last deploy. Then this tree's program: the same settings, which must change nothing; the change to the private relay; the same again; the way back; forward; and the end, without the old relay |
| `stopped` | The change to the private relay cut off three times: Ctrl-C, a right that is missing, and a computer that stops while AWS makes the server; and how it goes on each time |
| `new` | A stack from nothing with the final settings; then its bastion, which can ask for a connection only when the stack's network is there |

Before each deploy there is a preview, and the plan check (`scripts/check-plan.ts`) judges its plan. The commits of the live stack
stand in `prepare.py`.

## What stands in for AWS

[Moto](https://github.com/getmoto/moto), and in `simulator.py` what it lacks:

| Call | What the stand-in does |
|---|---|
| Cloud Control for `MicrovmImage` and `NetworkConnector` | Keeps what it is given, and is ready at once |
| Budgets: who hears of one, its tags | Gives back what the budget was made with |
| `UpdateBudget` | Puts the new budget in the place of the old one |
| `DescribeSubnets` by the id of an IPv6 block | Asks Moto by the subnet's id |
| The state of a subnet's IPv6 block | Written as AWS writes it, where Moto writes a structure |
| The tags of `CreateDhcpOptions` | Put on afterwards, because Moto forgets them |
| `RunInstances` with IPv6 addresses | Given to the server afterwards, because Moto takes only their number |
| The security groups of a server | Those of its network interface, where Moto says none |
| The end of a server | Its addresses are free again, where Moto keeps them |
| A server without a public address | Moto's empty address is left out |
| `RunInstances` with an address that another server holds | The refusal is written as AWS writes it, where Moto breaks off |

## A deploy that was cut off

After Ctrl-C and after an error the same deploy goes on, and nothing else is needed. After a kill or a crash it needs help,
since Pulumi did not hear what AWS made in the meantime:

1. See that no Pulumi runs any more, then `pulumi cancel dev` takes its lock away.
2. The state holds which resource was not finished, and the next deploy names it. If AWS has it, delete it there: it is new, and
   Pulumi would make a second one. For the private relay's server AWS refuses that, because the address is in use.
3. The same deploy again makes what is missing. It warns about the old one until
   `pulumi refresh --target '<its urn>'` is answered with "clear".

Do not answer "import" there: Pulumi 3.284.0 then forgets the resource
([issue 26414](https://github.com/pulumi/pulumi/issues/26414)).

## What it cannot show

- **Rights.** Moto lets everybody do everything. `make check-policies` asks AWS itself.
- **Time.** Everything is ready at once: no waiting, no build of an image, no start of a server. What runs on a server is not
  tried at all.
- **What AWS refuses and Moto takes,** such as a policy that is too long or an address that is still held by another server.
- **MicroVMs.** Their two resources are made up (the table above).
