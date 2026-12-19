# Changelog

The section of a version becomes the text of its GitHub release.

## 1.2.4

This release fixes five bugs, two of them security problems. Updating is recommended.

### Security

- **A flood of queries could take DNS down for the whole network.** There was no limit on how many UDP queries were worked on at once. If a device allowed to use zinkhole sent very many of them while the upstream servers did not answer, memory ran out within seconds, and local names got no answer either. Now at most 2048 UDP queries are worked on at once, and at most 512 wait for the answer to another query. Under the same flood, memory use stays low and local names are still answered at once.
- **The sync secret or a password could end up in the log.** A typo in the config file, such as a missing quote on the `secret` line, gave an error that repeated the whole line. Errors about upstream and list URLs could show a password in the URL in the same way. Errors now name the line and column but never repeat the text. If you ever had such an error, look through your old logs, and replace the secret on all your servers if it is in them.

### Fixed

- **Blocking could switch off without notice.** When a list's server sent an error page or nothing at all, but reported success, that was taken for the new list: the real one was replaced and its domains were no longer blocked. This now counts as a failed download, so the previous lists stay in use and the download is tried again. A list with only comments, or an empty file of your own, still loads.
- **The part of a DNS-over-HTTPS URL after the `?` was dropped.** With an upstream server such as `https://dns.example/dns-query?token=abc`, queries went to `https://dns.example/dns-query`. The full URL is now used.
- **Encrypted upstream servers with an IPv6 address in the URL never worked.** `zinkhole check` accepted them, but every connection failed. For `quic://` they now work. For `https://` the config is rejected, with an error that asks for the server's name instead.
