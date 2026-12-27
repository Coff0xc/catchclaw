# CatchClaw on Linux with Docker

The container builds the same defensive suite for Linux as the release packager. It contains the workbench, durable runtime, export connector, detection-quality command, supply patch-review and ingress posture-review commands, dependency notices and checked package manifest. The default process is the runtime, as an unprivileged user, with a numeric loopback listener.

Build from a clean trusted source checkout. The base image supplies the Go toolchain and is pulled during the build. The final image has only the suite files and a working directory.

```sh
docker build --pull -f deploy/Dockerfile -t catchclaw-suite:local .
```

Run the synthetic HTTP exercise within its isolated network namespace. It demonstrates a decision, denial, cross-platform association and replay after restart.

```sh
docker run --rm --network none --read-only --tmpfs /tmp:rw,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges \
  catchclaw-suite:local --exercise-demo /tmp/exercise
```

Execute the two embedded synthetic detection-quality exercises inside the same image. They need neither network access, mounts, credentials nor a running service. Their JSON reports describe limited synthetic-quality evidence. The packaged supply and perimeter reviews support synthetic offline patch and posture reviews under the same network and privilege restrictions.

```sh
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint /opt/catchclaw/catchclaw-quality catchclaw-suite:local
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint /opt/catchclaw/catchclaw-quality catchclaw-suite:local --review
```

For a persistent local desk, prepare a private storage directory owned by the account running the service. The initialization below creates a fresh demo subdirectory. Use a fresh absolute path for each exercise.

```sh
mkdir -m 700 "$PWD/catchclaw-data"
docker run --rm --network none --read-only \
  --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,src=$PWD/catchclaw-data,dst=/workspace" \
  catchclaw-suite:local --init-demo /workspace/demo
```

On a Linux Docker host, explicitly selected host networking makes the service's loopback listener accessible from the host browser. Ports are not published, and the runtime requires a numeric loopback address. Use an exclusively controlled host; host networking shares its network namespace. See the [Docker host networking guide](https://docs.docker.com/engine/network/drivers/host/) and [isolated network driver guide](https://docs.docker.com/engine/network/drivers/none/).

```sh
docker run --rm --name catchclaw-runtime --network host --read-only \
  --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,src=$PWD/catchclaw-data,dst=/workspace" \
  catchclaw-suite:local --config /workspace/demo/config.json \
  --state /workspace/demo/state --listen 127.0.0.1:8080
```

Open `http://127.0.0.1:8080/runtime/` on the host with the exercise credentials in the private mounted directory. Probe `/readyz` before connecting. Stop with `docker stop catchclaw-runtime`, and run the same service command to reopen the same state. For a separately approved field registration, follow the [field workspace procedure](../docs/enterprise/field-workspace.md), passing paths within the mounted directory (use a fresh field subdirectory).

The mount holds configuration, credentials, state and evidence. Take a consistent backup while the service is stopped before switching the image version. Verify the new version against a separate restored copy and the producer receipts before opening the live state. Keep the prior image and data backup until acceptance completes. The [runtime operations guide](../docs/enterprise/runtime-operations.md) describes readiness, recovery and supervision.

The container build is exercised by the Linux workflow. Native ZIPs are available for local Windows and macOS use. Kubernetes, multi-host state replication, a remotely accessible managed SaaS deployment and image-registry publication have separate acceptance requirements.
