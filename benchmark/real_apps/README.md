# Real-application positive corpus (D-62, BL-42)

Track A is synthetic Java servlets. This slice is the start of a measurement on
real applications at pinned vulnerable versions, with the fixed version as the
negative. It is defined here and has not been run: no image has been pulled and
no scan has been made, so it supports no recall claim yet.

`slices.json` holds the targets, the rules, the recall floor and the false-candidate
ceiling (written before any run), and the projects left out with the reason.
`tests/unit/test_real_app_slices.py` keeps the file consistent.

Needs Docker to run, and only the first run does: pull the pinned images, scan the
vulnerable pin and the fixed pin with the same command, compare to the floor and
the ceiling. A script for that run is a later step; it must start with
`docker manifest inspect` on each tag and stop on a missing one.
