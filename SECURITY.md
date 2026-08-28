# Security policy

Bordercase sends real HTTP requests. Only run it against systems you own or have explicit permission to test.

The configuration requires three things before a scan can start:

- A written authorization acknowledgement.
- A named owner and scope.
- An allowlist containing the exact target hostname.

The included fixtures are isolated local applications built specifically for this repository. They contain intentional vulnerabilities and must never be used as a production starting point.

Do not commit real bearer tokens, cookies, customer data, or captured production responses. Use dedicated test accounts and short lived credentials supplied through environment variables.

To report a vulnerability in Bordercase itself, open a private security advisory on GitHub. Please include the affected version, reproduction steps, and the practical impact.
