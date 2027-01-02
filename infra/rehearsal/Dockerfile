# Everything the rehearsal needs (README.md), so that it runs without a network: the Pulumi command line, the two real
# providers, Moto, and the three programs. Built from the folder that prepare.py makes.
FROM python:3.13-slim-bookworm
WORKDIR /rehearsal
COPY fetch.py /
RUN python3 /fetch.py https://nodejs.org/dist/v24.22.1/node-v24.22.1-linux-arm64.tar.xz \
      dbabf7a1cbf947e6059ffad2c27b80041db97dea1e553b62afdee7f13fca336e /opt \
 && ln -s /opt/node-v24.22.1-linux-arm64/bin/* /usr/local/bin/ \
 && python3 /fetch.py https://github.com/pulumi/pulumi/releases/download/v3.284.0/pulumi-v3.284.0-linux-arm64.tar.gz \
      c6fb7d0578c8ec1b8064114b61d11208bc4cf99decbee20e174361709bbca6eb /opt \
 && ln -s /opt/pulumi/* /usr/local/bin/ \
 && python3 /fetch.py https://github.com/pulumi/pulumi-aws/releases/download/v7.10.0/pulumi-resource-aws-v7.10.0-linux-arm64.tar.gz \
      ee09d8e19cb79c79bb647b70ed841cc0f3367f7cc581ce466d8879f6373a5813 /opt/pulumi-home/plugins/resource-aws-v7.10.0 \
 && python3 /fetch.py https://github.com/pulumi/pulumi-aws-native/releases/download/v1.79.0/pulumi-resource-aws-native-v1.79.0-linux-arm64.tar.gz \
      bc7a2e73fe42b6f511909e0c5f5f88f2a61c4bb2167f3d2517d45f0f4f99b2be /opt/pulumi-home/plugins/resource-aws-native-v1.79.0 \
 && PULUMI_HOME=/opt/pulumi-home pulumi plugin ls
RUN pip install --no-cache-dir "moto[server]==5.2.7"
COPY today/infra/package.json today/infra/package-lock.json /opt/packages/
RUN cd /opt/packages && npm ci --ignore-scripts --no-audit --no-fund
COPY live /rehearsal/live
COPY network /rehearsal/network
COPY today /rehearsal/today
# The plan check, compiled once.
RUN for p in live network today; do ln -s /opt/packages/node_modules $p/infra/node_modules; done \
 && cd today/infra && node_modules/.bin/tsc --strict --target es2022 --module commonjs --moduleResolution node --types node --rootDir . --outDir /opt/check scripts/check-plan.ts
COPY simulator.py rehearse.py /rehearsal/
ENTRYPOINT ["python3", "-u", "/rehearsal/rehearse.py"]
