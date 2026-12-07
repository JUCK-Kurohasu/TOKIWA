"""TOKIWA watching itself (audit #79): silent sensors, LLM budget, triage backlog, ``/api/v1/metrics``.

``GET /api/v1/health`` stays a liveness probe that always says ok (#93 / #177). What this package adds is the part
that tells an operator that the *detection* is blind or starved while the process is fine:

* :mod:`~tokiwa.selfmon.silence`  - ingest / gate tokens that stopped being used (``system.sensor_silent``);
* :mod:`~tokiwa.selfmon.checks`   - LLM budget thresholds, triage backlog, audit-row health;
* :mod:`~tokiwa.selfmon.jobs`     - the periodic job that raises them as internal alerts (``system.*``, no source IP);
* :mod:`~tokiwa.selfmon.claims`   - "once per episode" bookkeeping in the database, shared by all workers;
* :mod:`~tokiwa.selfmon.metrics`  - the Prometheus text for ``GET /api/v1/metrics`` (``metrics``-scope token);
* :mod:`~tokiwa.selfmon.counters` - in-process counters (per worker).

The jobs are registered by importing :mod:`tokiwa.selfmon.jobs` from ``api/routes/metrics.py`` (and
``readiness.py``); ``runtime.SERVICE_PACKAGES`` is not extended.
"""
