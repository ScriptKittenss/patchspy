# Contributing to patchspy

Thanks for helping. patchspy only reads the two files you give it, it never
runs them, and it explains changes in plain words. Keep both of those true in
every change.

## Set up

You need Python 3.10 or newer.

```
git clone https://github.com/ScriptKittenss/patchspy
cd patchspy
pip install -e ".[test]"
pytest
```

The tests compare the two small Windows programs in `examples/`. On Linux
with gcc they also build and compare small Linux programs.

## Pick something

Issues labelled **good first issue** are a good place to start. Comment on the
issue before you begin so two people do not do the same work.

## Make the change

- Keep the plain-words style: say what changed for the person reading the
  report, not only which function moved.
- Add or update a test when you change behaviour.
- Run `pytest` before you open the pull request. It must pass.
- One change per pull request, with a title that says what it does.

## Questions

Open a Discussion, or comment on the issue. New contributors are welcome,
including first pull requests.
