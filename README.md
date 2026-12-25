# authkeyvet

Static review of SSH `authorized_keys` files. It reads the file and reports the
entries that give away more than they should: DSA keys, small RSA keys,
`from="*"`, `permitopen="any"`, `environment=` with a loader path, forced
commands with shell metacharacters, a certificate authority without
`principals=`, and duplicate keys.

Standard library only. No connection, no key is ever used to log in.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `ssh-dss-key` | high | `ssh-dss` (DSA) is disabled by default in modern OpenSSH. |
| `rsa-too-small` | high | RSA key smaller than 2048 bits. |
| `from-wildcard` | high | `from="*"` or `from="any"`. |
| `permitopen-any` | high | `permitopen="any"` allows forwarding anywhere. |
| `permitlisten-any` | high | `permitlisten="any"` allows remote forwarding on any port. |
| `environment-ld-preload` | high | `environment=` sets `LD_PRELOAD`, `LD_LIBRARY_PATH`, `PYTHONPATH`, `PERL5LIB` or `RUBYOPT`. |
| `command-shell-metachar` | high | The forced `command=` contains `;`, `|`, `&`, backtick, `$`, parentheses or redirection. |
| `ssh-rsa-sha1` | medium | The key type is `ssh-rsa`, which negotiates SHA-1 signatures. |
| `rsa-small` | medium | RSA key is 2048 bits; 3072 bits or ed25519 is recommended. |
| `from-any` | medium | No `from=` option (and not `cert-authority`): the key works from any address. |
| `environment-option` | medium | `environment=` injects variables into every login. |
| `cert-authority-unrestricted` | medium | `cert-authority` without `principals=` accepts a certificate for any user. |
| `principals-wildcard` | medium | `principals="*"`. |
| `unknown-key-type` | medium | A key type outside the common OpenSSH types. |
| `unrestricted-key` | low | No options at all: full shell, port forwarding and agent forwarding. |
| `duplicate-key` | low | The same key blob appears on an earlier line. |

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m authkeyvet --help
```

## Usage

```console
$ authkeyvet ~/.ssh/authorized_keys
$ authkeyvet /home/*/.ssh/authorized_keys
$ authkeyvet /etc/ssh/authorized_keys.d/
$ authkeyvet authorized_keys --format json
$ authkeyvet authorized_keys --fail-on medium
```

A directory is walked for files named `authorized_keys` or starting with
`authorized_keys` (so `authorized_keys2` and `authorized_keys.d/*` are found).

Options:

- `--format text|json` — default `text`.
- `--fail-on low|medium|high|never` — lowest severity that makes the exit code 1.
  Default `high`.
- `--list-rules` — print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable file or a line that could not be parsed.

## Example

`examples/authorized_keys`:

```text
# /home/deploy/.ssh/authorized_keys with the usual problems
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA5u/zemsFtTGHMB+0HYKqdpVr8idUOKnuTaaA3VwRA+ deploy@ci
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQCdZ6zQOqY2fdR6sfuX+LKeqnu71ONCdgBJxqnlvg387L+oJjf1m3I6Tf4/dHt18MV8MDjuJD6snsfdbzQsIMyErIzjJn+SVhW5WNIQ+VFw9V7fId+gZn1n+GEF4nb+I/8Bhj6YkAUgzt/JxkawEemM19lzWx+XZ0x6JVzV/h2AFw== old@laptop
...
from="*.example.com",command="/usr/local/bin/backup.sh" ssh-ed25519 ... key1@host
from="*" ecdsa-sha2-nistp256 ... bob@laptop
command="/usr/local/bin/upload.sh; /bin/sh" ssh-ed25519 ... key2@host
from="10.0.0.0/8",permitopen="any",environment="LD_PRELOAD=/tmp/lib.so" ssh-ed25519 ... key3@host
cert-authority ssh-ed25519 ... key4@host
```

```console
$ PYTHONPATH=src python3 -m authkeyvet examples/authorized_keys --fail-on never
```

```
HIGH line 3    rsa-too-small
       RSA key is 1024 bits; 2048 bits is the minimum and 3072 or ed25519 is better
       key: ssh-rsa old@laptop
HIGH line 5    ssh-dss-key
       ssh-dss (DSA) keys are disabled by default in modern OpenSSH; replace with ed25519 or RSA
       key: ssh-dss legacy@server
HIGH line 7    from-wildcard
       from="*" restricts nothing; name the hosts or networks that may use this key
       key: ecdsa-sha2-nistp256 bob@laptop
HIGH line 8    command-shell-metachar
       the forced command contains shell metacharacters; it is passed to a shell and can run more than intended
       key: ssh-ed25519 key2@host
HIGH line 9    environment-ld-preload
       environment= sets a loader or interpreter path that runs code from this login
       key: ssh-ed25519 key3@host
HIGH line 9    permitopen-any
       permitopen="any" allows forwarding to any host and port
       key: ssh-ed25519 key3@host
MED  line 2    from-any
       no from= option: the key is accepted from any address
       key: ssh-ed25519 deploy@ci
MED  line 3    from-any
       no from= option: the key is accepted from any address
       key: ssh-rsa old@laptop
MED  line 3    ssh-rsa-sha1
       the ssh-rsa key type negotiates SHA-1 signatures; prefer ssh-ed25519 or an rsa-sha2 key type
       key: ssh-rsa old@laptop
MED  line 4    from-any
       no from= option: the key is accepted from any address
       key: ssh-rsa alice@workstation
MED  line 4    rsa-small
       RSA key is 2048 bits; 3072 bits or ed25519 is recommended for new keys
       key: ssh-rsa alice@workstation
MED  line 4    ssh-rsa-sha1
       the ssh-rsa key type negotiates SHA-1 signatures; prefer ssh-ed25519 or an rsa-sha2 key type
       key: ssh-rsa alice@workstation
MED  line 5    from-any
       no from= option: the key is accepted from any address
       key: ssh-dss legacy@server
MED  line 8    from-any
       no from= option: the key is accepted from any address
       key: ssh-ed25519 key2@host
MED  line 9    environment-option
       environment= injects variables into every login with this key
       key: ssh-ed25519 key3@host
MED  line 10   cert-authority-unrestricted
       cert-authority without principals= accepts a certificate for any user signed by this CA
       key: ssh-ed25519 key4@host
MED  line 12   from-any
       no from= option: the key is accepted from any address
       key: ssh-ed25519 deploy@ci
LOW  line 2    unrestricted-key
       no options: the key grants a full shell with port forwarding and agent forwarding
       key: ssh-ed25519 deploy@ci
LOW  line 3    unrestricted-key
       no options: the key grants a full shell with port forwarding and agent forwarding
       key: ssh-rsa old@laptop
LOW  line 4    unrestricted-key
       no options: the key grants a full shell with port forwarding and agent forwarding
       key: ssh-rsa alice@workstation
LOW  line 5    unrestricted-key
       no options: the key grants a full shell with port forwarding and agent forwarding
       key: ssh-dss legacy@server
LOW  line 12   duplicate-key
       the same key already appears on line 2
       key: ssh-ed25519 deploy@ci
LOW  line 12   unrestricted-key
       no options: the key grants a full shell with port forwarding and agent forwarding
       key: ssh-ed25519 deploy@ci

summary: 6 high, 11 medium, 6 low in 1 file(s)
```

The clean example produces:

```console
$ PYTHONPATH=src python3 -m authkeyvet examples/clean_authorized_keys
authkeyvet: no findings in 1 file(s)
```

## Notes

- RSA size is read from the key blob's modulus; ed25519 is reported as 256
  bits and ECDSA by its curve name.
- `from=` patterns are comma separated and may include wildcards; only `*` and
  `any` are treated as "no restriction".
- The key material is parsed but never logged beyond the key type and comment.
- A `cert-authority` line without `from=` is not reported as `from-any`: it is
  a CA, and `cert-authority-unrestricted` covers the missing `principals=`
  case instead.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```
