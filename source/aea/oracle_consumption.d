/// Pure retention of authenticated oracle advice; no model output grants authority.
module aea.oracle_consumption;

import aea.decision;
import aea.decision_record;
import aea.oracle_intent;
import aea.oracle_response;
import aea.slonad;

@safe pure nothrow @nogc
void retainOracleAdvice(ref const OracleIntent question, ref const OracleObservation observation,
        ref const DecisionMeta meta, ref Result!RetainedDecision output)
{
    if (question.phase != OracleIntentPhase.pending || observation.disposition != OracleDisposition
            .ready)
    {
        fail(ErrKind.badState, DecisionStatus.phase, output);
        return;
    }
    if (meta.retainedSlot > question.deadlineSlot || meta.retainedSlot < question.requestedSlot)
    {
        fail(ErrKind.badState, DecisionStatus.temporal, output);
        return;
    }
    const binding = DecisionBinding(question.sequence, question.policyEpoch, question.candidates);
    Result!Decision parsed;
    decodeDecision(observation.body, question.decisionFormat, binding, parsed);
    retainDecision(meta, parsed, output);
}
