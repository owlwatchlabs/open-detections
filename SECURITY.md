# Reporting a security issue

If you find a security issue in this repository's code (run.py, record.py, the tests or the workflow), please
report it privately rather than in an issue:

- on GitHub: this repository's **Security** tab, then **Report a vulnerability**. Only the maintainers see it.
- or by email to security@getowlwatch.com.

For Owlwatch itself (the app, the website or an install), email security@getowlwatch.com.

Please say what you ran, what happened and what you expected, with the smallest file of events that shows it. Replace
your account ids, addresses and names first, with made-up ones: AWS's documentation values such as 111122223333 and
192.0.2.10 work.

Only the latest export is kept up to date. A fix is made in Owlwatch's detection library and arrives here with the
next export.

A rule that misses an attack or alerts on something harmless isn't a security issue. Please open an issue for it
instead (see CONTRIBUTING.md).
