"""Data retention, capacity guard and ingest protection (audit #80, #171, #231).

* :mod:`tokiwa.retention.protect`   what is never deleted (one decision point)
* :mod:`tokiwa.retention.capacity`  free space, pressure / degraded-storage state, ``slim_event``
* :mod:`tokiwa.retention.purge`     the batch purge / body scrub, dry run
* :mod:`tokiwa.retention.jobs`      the ``@periodic`` jobs (imported by the routes so they register)
* :mod:`tokiwa.retention.ingest_guard`  ingest failure statistics and the per-token rate limit
* :mod:`tokiwa.retention.cli`       ``tokiwa retention run|status|vacuum``

Submodules are imported by name; this package imports nothing itself so that ``tokiwa.pipeline`` can use
``tokiwa.retention.capacity`` without a cycle.
"""
