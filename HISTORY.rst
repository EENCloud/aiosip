.. :changelog:

History
-------

1.0.0 (2026-12-01)
------------------

* ``aiosip.__version__`` is now ``1.0.0`` (was ``0.1.0``). It is part of the default
  SIP ``User-Agent`` header, which becomes ``Python/x.y.z aiosip/1.0.0``.
* Python 3.14 support: ``Application`` no longer creates an ``aiodns.DNSResolver``
  as a default argument at import time (raised ``RuntimeError: There is no current
  event loop`` on 3.14). A resolver bound to the app's loop is created per instance.
* Replace deprecated ``asyncio.iscoroutinefunction`` with ``inspect.iscoroutinefunction``.
* Drop child watcher setup from the pytest plugin (removed in Python 3.14).
* Use raw strings for SIP URI / Contact regexes (invalid escape ``SyntaxWarning``).
* Fix test fixtures for current pytest (``yield_fixture``, ``yield`` in async
  functions, un-awaited ``Application.run``).

0.2.0 (2017-09-14)
------------------

* A lot of bugs fixes
* Proxy support
* aiohttp dependency removed in favor of multidict
* Code refactoring
* Special thanks to Simon Gomizelj (vodik) on this release: almost come from his contributions

0.1.0 (2014-12-28)
------------------

* First release on PyPI.
