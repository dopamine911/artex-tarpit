"""artex-tarpit: synthetic enterprise tarpit for defensive deception.

Hard safety rails (see docs/01-design-brief.md section 5):
  1. No outbound connections except to operator-configured alert sinks and
     to callbacks the probing party itself supplied.
  2. Answers only on operator-designated listen addresses/ports (scope lock).
  3. All served content is synthetic, generated from a deployment seed.
     No real PII, no real credentials, ever.
"""

__version__ = "0.1.0"
