# Files for the container

- `seccomp.json` says which system calls the container may make. It is Docker's own default profile
  ([moby/profiles](https://github.com/moby/profiles/blob/8c7b0d245fcc96dcb12ded02e1c2a976933cda90/seccomp/default.json),
  Apache License 2.0, copyright The Moby Authors) with three changes for Chrome's sandbox:
  - `clone` may make new user, process and network namespaces (Docker's mask is 2114060288, here it is
    235012096). Mount and other namespaces stay blocked
  - `unshare` may do the same
  - `chroot` is allowed. The kernel still asks for the right to do it, which Chrome has only inside its
    own namespace
- `as-user` runs a command as the normal user `socbox` instead of root. SOC Box's commands in
  the container are links to it, so `docker compose exec socbox socbox-livetest` doesn't run as root
