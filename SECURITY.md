# Security policy

rimlatch is a security gate, so a way round it is a vulnerability. Please report one privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting for this repository: open [a new security advisory](https://github.com/ujai/rimlatch/security/advisories/new) (the **Security** tab, then **Report a vulnerability**). Do not open a public issue or pull request for it, and do not include a working exploit against someone else's site.

A useful report has:

- the rimlatch version or commit, and how it was run (`check`, `probe`, or the GitHub Action);
- the smallest repository, policy, workflow input or HTTP response that shows the problem;
- what you expected rimlatch to do, and what it did.

Reports are read and answered through the advisory itself. This is a small project with no paid support, so there is no guaranteed response time and no bug bounty. A fix is released first and the advisory published afterwards, with credit if you want it.

## Supported versions

| Version | Supported |
| --- | --- |
| `0.2.x`, and the `v0` Action tag that follows it | Yes: fixes go into the next `0.2.x` release |
| Anything older | No |

## In scope

- **The SSRF guard of `probe`**: any way to make it request a loopback, private or reserved address without the flag that opens it, including through redirects, DNS answers, IPv6 forms of an IPv4 address or URL parsing.
- **Policy and ratchet bypasses**: a change that loosens the surface (a lost guard, a new unguarded entry, a weakened policy, a stale or unsuppressible suppression) and still exits `0` without a finding it should have raised.
- **The GitHub Action**: shell or command injection through an input, an input read as another option, a path that escapes the workspace, or CLI output that reaches the runner as a workflow command.
- **Extractor and probe gaps that hide something rimlatch says it sees**: a route, proxy, Worker config, script origin or response header that is in a documented shape and is skipped or misread.
- Reading or writing through a symlink, or outside the project directory, in `snapshot` or `check`.

These five classes are re-tested by hand every quarter: see [MAINTENANCE.md](MAINTENANCE.md#quarterly-review).

## Out of scope

- Anything listed under [What rimlatch does NOT prove](README.md#what-rimlatch-does-not-prove). Those are documented limits, not vulnerabilities: authorisation logic, guards in other modules, opaque Worker routing, routes that are not extracted.
- A finding rimlatch raises that you disagree with, or a rule you would like added. Open an ordinary issue.
- An attacker who can already rewrite the workspace while the Action's step runs, edit the workflow, or push to the protected base branch.
- Vulnerabilities in the sites you probe, in Node.js, in GitHub Actions or in the two runtime dependencies (`typescript`, `smol-toml`). Report those to their owners; tell us only if rimlatch's use of them is what makes it exploitable.
- Denial of service that needs a repository or response far beyond the documented limits to be merely slow.
