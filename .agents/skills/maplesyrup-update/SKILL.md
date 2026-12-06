---
name: maplesyrup-update
description: Deploy a new maplesyrup version to production (maplesyrup.space) on incus atlas:freenet-prod-mkg, a NixOS container that also runs the Freenet node, Continuwuity, clover-search, fedlink and bumblebee. Bump the flake input in free-network/nixos-infra, build the system closure locally, copy only missing store paths into the container, switch, and verify. Triggers on: deploy maplesyrup, update prod, roll out the bridge, deploy to maplesyrup.space, update freenet-prod-mkg, check the prod bridge.
---

# maplesyrup-update

Adapted from clover-search's `clover-update` skill. It is the same container and the same procedure.

Production runs in the incus container **`atlas:freenet-prod-mkg`** (remote `atlas` =
`https://atlas.si.plan.ai:8443`). Its flake is `nixosConfigurations.freenet-prod-mkg` in
[free-network/nixos-infra](https://github.com/free-network/nixos-infra), checked out at
`~/free-network-nixos-infra` (not `~/nixos-infra`) and cloned to `/etc/nixos` in the container.
The bridge config is `hosts/freenet-prod-mkg/maplesyrup.nix`, which uses this repo's
`nixosModules.default` through the `maplesyrup` flake input.

## What runs there (maplesyrup side)

| Unit | What |
|---|---|
| `maplesyrup.service` | The bridge (`services.maplesyrup`), appservice on `127.0.0.1:29330`, state in `/var/lib/private/maplesyrup` |
| `continuwuity.service` | Homeserver `maplesyrup.space` on `127.0.0.1:6167`; its root pre-start re-registers the appservice from the bridge config on every start |
| `freenet-node.service` | The Freenet node the bridge talks to (`ws://127.0.0.1:7509`) |
| `nginx.service` | Site, `.well-known/matrix`, `/_maplesyrup/media/` → bridge, FluffyChat on `web.maplesyrup.space` |

A Cloudflare tunnel serves `maplesyrup.space`, `backend.maplesyrup.space` and `web.maplesyrup.space`. Nothing listens publicly.
The secrets `master.key`, `as_token` and `hs_token` are root-only files in `/var/lib/maplesyrup-secrets` and never go in the Nix store.
**Losing `master.key` makes every bridged River identity unusable.**

## Update procedure

Build **locally**: the container has 4 GB RAM.

1. Push the maplesyrup change to `trunk` first (the flake pulls `github:free-network/maplesyrup`).
2. Bump the input and build:
   ```sh
   cd ~/free-network-nixos-infra && git pull --ff-only
   nix flake update maplesyrup        # only this input: keeps nixpkgs and the other services as deployed
   nix build .#nixosConfigurations.freenet-prod-mkg.config.system.build.toplevel -o /tmp/prod-system
   ```
   The other inputs (clover-search, fedlink, bumblebee) stay pinned unless the user asks for them too.
3. Copy only the store paths the container lacks. `nix copy` has no incus transport, so stream a NAR export instead:
   ```sh
   P=$(readlink -f /tmp/prod-system)
   nix-store -qR $P > /tmp/closure.txt
   incus exec atlas:freenet-prod-mkg -- sh -c 'while read p; do [ -e "$p" ] || echo "$p"; done' < /tmp/closure.txt > /tmp/missing.txt
   nix-store --export $(cat /tmp/missing.txt) | incus exec atlas:freenet-prod-mkg -- nix-store --import
   incus exec atlas:freenet-prod-mkg -- nix-store --verify-path $P
   ```
4. Switch:
   ```sh
   incus exec atlas:freenet-prod-mkg -- sh -c "nix-env -p /nix/var/nix/profiles/system --set $P && $P/bin/switch-to-configuration switch"
   ```
5. Commit and push nixos-infra. The convention is
   `freenet-prod-mkg: maplesyrup <short rev> (<what changed>)`. Then update the container's checkout:
   `incus exec atlas:freenet-prod-mkg -- git -C /etc/nixos pull --ff-only`.
6. Verify (below).

New migrations run on bridge start, so no separate step is needed. A change to the appservice registration
(namespaces, `receive_ephemeral`) takes effect when Continuwuity restarts. The switch restarts it only if its
pre-start script changed, so if it didn't, run `systemctl restart continuwuity maplesyrup`.

## Verify / operate

```sh
incus exec atlas:freenet-prod-mkg -- systemctl is-active maplesyrup continuwuity freenet-node nginx
incus exec atlas:freenet-prod-mkg -- journalctl -u maplesyrup -n 30 --no-pager      # expect "maplesyrup running as @maplesyrup:maplesyrup.space"
incus exec atlas:freenet-prod-mkg -- systemctl show maplesyrup -p ExecMainStartTimestamp
curl -s https://maplesyrup.space/.well-known/matrix/client
```

## Gotchas

- The container runs other people's services: switch the whole system, but don't restart units that
  are not maplesyrup's unless the change needs it.
- Never name a unit `freenet` on NixOS (`freenet update` rewrites a unit of that name).
- Disk on this workstation is tight: `nix-collect-garbage` the old `/tmp/prod-system` closures if space runs low.
