# Contributing

Bordercase is a focused working MVP. Changes should preserve three rules:

1. A passing probe must produce concrete evidence, not a guess.
2. A control request must prove that the protected route is actually reachable before an authorization result is trusted.
3. New active probes must remain scoped to explicitly authorized and allowlisted targets.

Run the complete local gate before opening a pull request:

```bash
npm install
npm run verify
```

Keep fixtures deterministic, avoid real credentials, and add a test for every new probe type or risk calculation.
