# Changelog

The section of a version becomes the text of its GitHub release.

## 1.2.5

This release fixes 13 bugs, one of them a security problem. Updating is recommended, above all if zinkhole runs on a machine with several addresses or uses IPv6.

### Security

- **Some names could get past the block list.** A DNS name can hold a dot inside one of its parts, written `a\.b.tracker.net`. If a site used such a name as an alias for a tracker, the alias was not checked, so the tracker was reachable although `tracker.net` was blocked. These names are now checked like all others.

### Fixed: not answering

- **No answer on machines with more than one address.** When zinkhole listened on all addresses (`0.0.0.0` or `[::]`) and a device asked one of the machine's extra addresses, the answer could leave from another address. Devices ignore such an answer, so it looked like a timeout. Answers now always leave from the address that was asked.
- **An IPv6 address that arrived late was never used.** While a machine starts, it can take a few seconds before it has its IPv6 addresses. If `listen` named such an address and zinkhole started first, it skipped the address until the next restart. On Linux it now listens for it ahead of time, and answers as soon as the machine has it.
- **One upstream server that could not handle a query stopped the others from being asked.** If the first server answered with an error such as `FORMERR` or `NOTIMP`, that error went to the device. Now the next server is asked. A plain DNS server that does not know EDNS (a common extension of DNS) is asked again without it.
- **A reload could make zinkhole ask itself.** A changed config file that both moved `listen` to another address and forwarded a zone to the old address was accepted, although the old address stays in use until a restart. Queries for that zone then went round in circles and failed. Such a reload is now refused, with an error that asks for a restart.
- **The reverse name of a local record looked as if it did not exist.** Asking for anything but its `PTR` record gave "no such name", which some software takes to mean that the `PTR` record does not exist either. It is now an empty answer.

### Fixed: installing and starting

- **A working server could be reported as unhealthy.** `zinkhole healthcheck` failed when the machine itself was not in `allow_clients`, and when IPv6 was switched off and `[::]` was the first listen address. Because of that, an install or update could be rolled back, and Docker could show the container as unhealthy. The health check now works in both cases. For that, zinkhole tells programs on its own machine that they are refused, instead of staying silent. Other devices that are not allowed still get no answer.
- **The installer did not put the old config back.** When `install.sh --config` was used and the new version did not start, the previous program came back but the new config stayed. Both are now put back.
- **Listen addresses that cannot be used together were only found when starting.** With `0.0.0.0:53` and `127.0.0.1:53` in the same list, or the same address twice, `zinkhole check` said the config was fine, but the server did not start. `check` now reports it. Such a config never worked, so no running server is affected.
- **A valid upstream server was rejected.** With zinkhole listening on IPv4 only, an upstream server on the same machine at `[::1]:53` was refused as "this server itself". It is now accepted.

### Fixed: log and sync

- **The query log was empty at log level `warn` or `error`.** Queries are now logged whenever `queries = true`, whatever the level.
- **The `SIGUSR1` summary was missing at log level `warn` or `error`.** It is now always written.
- **A replica did not try again after it could not save its settings.** If the disk was full or read-only for a moment, the replica kept working, but would have started with old settings after a restart. It now tries again at every sync, and logs when it works again.

## 1.2.4

This release fixes five bugs, two of them security problems. Updating is recommended.

### Security

- **A flood of queries could take DNS down for the whole network.** There was no limit on how many UDP queries were worked on at once. If a device allowed to use zinkhole sent very many of them while the upstream servers did not answer, memory ran out within seconds, and local names got no answer either. Now at most 2048 UDP queries are worked on at once, and at most 512 wait for the answer to another query. Under the same flood, memory use stays low and local names are still answered at once.
- **The sync secret or a password could end up in the log.** A typo in the config file, such as a missing quote on the `secret` line, gave an error that repeated the whole line. Errors about upstream and list URLs could show a password in the URL in the same way. Errors now name the line and column but never repeat the text. If you ever had such an error, look through your old logs, and replace the secret on all your servers if it is in them.

### Fixed

- **Blocking could switch off without notice.** When a list's server sent an error page or nothing at all, but reported success, that was taken for the new list: the real one was replaced and its domains were no longer blocked. This now counts as a failed download, so the previous lists stay in use and the download is tried again. A list with only comments, or an empty file of your own, still loads.
- **The part of a DNS-over-HTTPS URL after the `?` was dropped.** With an upstream server such as `https://dns.example/dns-query?token=abc`, queries went to `https://dns.example/dns-query`. The full URL is now used.
- **Encrypted upstream servers with an IPv6 address in the URL never worked.** `zinkhole check` accepted them, but every connection failed. For `quic://` they now work. For `https://` the config is rejected, with an error that asks for the server's name instead.
