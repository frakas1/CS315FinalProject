# Security check results

Run on 2026-11-30 19:36 at commit 5aa9f6c, Python 3.15.2.

| Check                                                             | Result                                   | Full output                    |
| ----------------------------------------------------------------- | ---------------------------------------- | ------------------------------ |
| Unit and integration tests (SR-01–08, 11, 12, 14, 16, 19, 24, 25) | Passed: 211 tests                        | [pytest.txt](pytest.txt)       |
| Dependency scan (SR-23)                                           | Passed: no known vulnerabilities         | [pip-audit.txt](pip-audit.txt) |
| Semgrep SQL and secrets scan (SR-15, SR-22)                       | Passed: 0 findings (187 rules, 28 files) | [semgrep.txt](semgrep.txt)     |
| Audit log tamper check (SR-19)                                    | Not run yet                              |                                |
| Log search (SR-20)                                                | Not run yet                              |                                |
