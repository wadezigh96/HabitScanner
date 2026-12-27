# Security Policy

## Reporting a vulnerability

Please report security issues **privately by email** instead of
opening a public issue:

**xyzkames@gmail.com**

Include what you found, how to reproduce it, and the impact you
believe it has. You will get an acknowledgement as soon as the
maintainer reads it; please allow reasonable time for a fix before
public disclosure.

## Scope

In scope: the HabitScanner web service (`/api/scan`, `/mcp`,
`/api/health`), the MCP server, and anything that could make the
scanner report a misleading score, leak data, or be abused as a
relay against upstream APIs.

Out of scope: vulnerabilities in the contracts HabitScanner scans
(report those to the contract owners), and rate limits or outages of
the public keyless upstreams it reads from.

## What HabitScanner never asks for

HabitScanner has no accounts and never needs your private key, seed
phrase, or viewing/spending key. If any page or message claiming to
be HabitScanner asks for one, it is not us — do not send it, and
please report it to the email above.

## Supported versions

Only the latest release (currently 1.2.0) and the hosted deployment
receive fixes.
