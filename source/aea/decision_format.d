/// Response representation committed before native oracle submission.
module aea.decision_format;

enum DecisionFormat : ubyte
{
    object,
    quotedObject,
}

/// Explicit controller delegation. Inference context alone grants no authority.
enum DecisionPermission : ubyte
{
    none,
    exactReadChoice,
}
