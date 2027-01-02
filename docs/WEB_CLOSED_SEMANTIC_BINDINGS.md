# Closed HTML/CSS semantic binding evidence

The existing parse5 structural/dependency analyzer and css-tree reference
checks remain in place. This additive cross-file observation uses actual
parse5 source positions for explicit closed DOM elements and attributes,
checks typed HTML attribute domains and resolves local IDRef relationships,
and uses actual css-tree property grammar matches and per-value grammar
traces to identify valid scalar CSS property values.

Simple compound, child and descendant selectors parsed by css-tree are
matched to explicit parse5 DOM elements, retaining the selector's actual
token ranges and matching element IDs. Negative tests preserve invalid
attribute domains, unresolved IDRefs, absent selector targets and actual
invalid CSS property grammar. Scripts, URLs, external resources, pseudo
selectors and unsupported constructs fail closed. This is bounded static
semantic matching, not browser computed styles, cascade, layout or
general browser behavior.
