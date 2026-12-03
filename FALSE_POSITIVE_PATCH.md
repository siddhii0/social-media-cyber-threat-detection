# False-positive patch

This update adds a conservative contextual adjustment for messages that the ML model already
classifies as `Safe`. Familiar academic/social coordination phrases (for example, "lecture notes"
or "please send me") can lower the text threat score when no explicit threat indicators are
present. The model's predicted category is not overridden.

The dashboard now also displays the model confidence, clearly labelled as uncalibrated.

This is a targeted mitigation, not a substitute for a larger labelled dataset and held-out
evaluation. Review false positives and false negatives before making performance claims.
