# Lessons Learned

A capture log of corrections, newest last. Entries are appended by
`endless lesson write`, which commits this file on the main checkout as it
writes — so recording a lesson never waits on a task landing, and never
dirties a worktree.

## Format

```
### [YYYY-MM-DD] One-line summary
<the lesson — what went wrong, why, and the rule that replaces it>
- **Project**: <project>
```

---

## Entries

### [2026-12-03] Importing a package is not a cost when the linker drops what is unused
While planning go-ghutil E-2734 (2026-12-03), I listed 'any program that imports ghutil also compiles in go-secrets and x/crypto/ssh' as a con of putting the GitHub App minter in the root package. Mike pointed out that the Go linker drops code a program never reaches, and that I keep treating such imports as an 'infection' when linking prevents it. Before naming an import as a cost, check what actually reaches the binary: package-level init() functions and initialized package vars of imported packages are kept and run, and reflection on methods can defeat dead-code elimination; unreached functions are dropped. Compile time and module downloads remain, but are not by themselves reasons to split a package.
- **Project**: go-ghutil
