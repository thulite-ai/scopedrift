# Changelog

## Unreleased

- A schema with `unevaluatedProperties` or `unevaluatedItems` now fails when a new `allOf` branch, a new `anyOf` or `oneOf`, or a new `additionalProperties` or `items` schema lets through keys or items it used to reject. These changes were reported as narrowed, and adding `additionalProperties: true` was reported as unchanged.

## 0.2.1 · 2026-12-19

Save verified input and output examples with `diff --export-tests`. Replay them against the earlier or proposed catalog without calling a server.
