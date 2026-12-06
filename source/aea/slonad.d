/// Bounded Slonad algebra: pure handlers describe state and effects as values.
/// The SBF ABI uses explicit result destinations and compile-time composition;
/// input values are const and no syscall or account write is available here.
module aea.slonad;

/// Elimination inherits its arms' attributes. Pure handlers use pure arms; an
/// interpreter may perform IO only after matching the successful plan here.
auto match(alias onError, alias onValue, T)(scope ref const Result!T input)
{
    if (input.successful)
        return onValue(input.value);
    return onError(input.error);
}

@safe pure nothrow @nogc:

enum ErrKind : ubyte
{
    badState,
    badInstruction,
    unauthorized,
    insufficient,
    overflow,
    capacity,
}

struct SlonError
{
    ErrKind kind;
    ulong detail = 502;
}

/// Total, stack-backed sum type. Only the selected alternative is observable
/// through exhaustive match. This avoids Phobos aggregate-return helpers that
/// the pinned SBF backend cannot lower within its ABI/stack limits.
struct Result(T)
{
    private bool successful;
    private SlonError error;
    private T value;

    private void setValue(scope ref const T next)
    {
        value = next;
        error = SlonError.init;
        successful = true;
    }

    private void setError(scope ref const SlonError next)
    {
        value = T.init;
        error = next;
        successful = false;
    }
}

enum FxTag : ubyte
{
    persistCore,
    persistJournal,
    appendReceipt,
    provisionAccount,
    persistDiscovery,
    persistProbe,
    persistCapability,
    persistOracleIntent,
}

/// Owned, inert description. Persistence uses a for revision/sequence and b for
/// its expected predecessor. AppendReceipt refers to the authenticated terminal
/// journal, never an untrusted byte pointer. ProvisionAccount uses a for the
/// account role and b for its exact funding deficit; creation/probe funding interprets it.
/// PersistDiscovery uses a/b for successor/predecessor revisions and is accepted
/// only by discovery/probe interpreters. PersistProbe has the same revision convention
/// and is accepted only by the durable probe interpreter. PersistOracleIntent
/// follows the same revision convention; only the authenticated oracle account
/// interpreters may consume it. Generic maintenance rejects it.
struct Fx
{
    FxTag tag;
    ulong a;
    ulong b;
}

enum size_t maxEffects = 5;

struct Plan(S)
{
    S state;
    Fx[maxEffects] effects;
    ubyte effectCount;
}

void ok(T)(scope ref const T value, ref Result!T output)
{
    output.setValue(value);
}

void fail(T)(scope ref const SlonError error, ref Result!T output)
{
    output.setError(error);
}

void fail(T)(ErrKind kind, ulong detail, ref Result!T output)
{
    const error = SlonError(kind, detail);
    fail(error, output);
}

/// A predicate becomes a total Kleisli arrow. Its successful value is unchanged;
/// no caller state is modified. Conditions live in this primitive, not handlers.
template require(alias predicate, ulong detail, ErrKind kind = ErrKind.badInstruction)
{
    enum preservesInput = true;

    void run(T)(scope ref const T value, ref Result!T output)
    {
        predicate(value) ? ok(value, output) : fail(kind, detail, output);
    }

    void verify(T)(scope ref const T value, ref Result!bool output)
    {
        const accepted = true;
        predicate(value) ? ok(accepted, output) : fail(kind, detail, output);
    }
}

/// Lift a detailed validator whose success status is zero into the same algebra.
template validated(alias validator)
{
    enum preservesInput = true;

    void run(T)(scope ref const T value, ref Result!T output)
    {
        const status = validator(value);
        status == 0 ? ok(value, output) : fail(ErrKind.badInstruction, cast(ulong) status, output);
    }

    void verify(T)(scope ref const T value, ref Result!bool output)
    {
        const status = validator(value);
        const accepted = true;
        status == 0 ? ok(accepted, output) : fail(ErrKind.badInstruction, cast(ulong) status, output);
    }
}

/// Statically composed validation/transformation pipeline. Intermediate arrows
/// preserve T; the final arrow may produce U. Result storage is an SBF ABI detail:
/// the target rejects aggregate returns, so only this adapter threads destinations.
/// Validation-stage markers are a compile-time protocol, not a client capability.
/// A marked stage must implement equivalent run/verify operations; verify may
/// expose only a successful true witness or the original failure.
private template validationStage(alias step)
{
    static if (__traits(hasMember, step, "preservesInput"))
    {
        static assert(is(typeof(step.preservesInput) == bool), "Validation marker must be boolean");
        static assert(step.preservesInput, "A validation stage must preserve its input");
        enum validationStage = true;
    }
    else
        enum validationStage = false;
}

template pipeline(steps...)
{
    void pipeline(T, U)(scope ref const T input, ref Result!U output)
    {
        static assert(steps.length != 0, "A pipeline needs at least one arrow");
        static if (steps.length == 1)
        {
            static if (validationStage!(steps[0]))
                steps[0].run(input, output);
            else
                steps[0](input, output);
        }
        else static if (validationStage!(steps[0]))
        {
            // An identity validation arrow has no transformed value to retain.
            // Keep the original const input borrowed for this synchronous call.
            Result!bool checked;
            steps[0].verify(input, checked);
            checked.match!((ref const SlonError error) { fail(error, output); }, (ref const bool accepted) {
                accepted ? aea.slonad.pipeline!(steps[1 .. $])(input, output) : fail(ErrKind.badState, 502, output);
            });
        }
        else
        {
            Result!T first;
            steps[0](input, first);
            first.match!((ref const SlonError error) { fail(error, output); }, (ref const T value) {
                aea.slonad.pipeline!(steps[1 .. $])(value, output);
            });
        }
    }
}

/// Short-circuit conjunction of named predicates, expanded at compile time.
template allOf(predicates...)
{
    bool allOf(T)(scope ref const T value)
    {
        static if (predicates.length == 0)
            return true;
        else
            return predicates[0](value) && aea.slonad.allOf!(predicates[1 .. $])(value);
    }
}

/// A typed record patch stages a fresh local value before publishing it to the
/// explicit destination. Unmentioned fields retain their exact values. This is
/// a value copy, not a deep copy of referenced data. Handlers use a distinct
/// destination to preserve their input; deliberately aliased destinations also
/// receive the complete patch, after all source fields have been consumed.
void updated(T, Patch)(scope ref const T previous, scope ref const Patch changes, ref T output)
{
    T next = previous;
    static foreach (i; 0 .. Patch.tupleof.length)
        __traits(getMember, next, __traits(identifier, Patch.tupleof[i])) = changes.tupleof[i];
    output = next;
}

void pure_(S)(scope ref const S state, ref Plan!S output)
{
    output = Plan!S.init;
    output.state = state;
}

void emit(S)(scope ref const Plan!S plan, scope ref const Fx effect, ref Result!(Plan!S) output)
{
    if (plan.effectCount >= maxEffects)
    {
        fail(ErrKind.capacity, 509, output);
        return;
    }
    Plan!S next = plan;
    next.effects[next.effectCount++] = effect;
    ok(next, output);
}

/// Bind over Result. k is a compile-time callable with immutable input and an
/// explicit Result destination; no function pointer or closure escapes a call.
void bind(alias k, T, U)(scope ref const Result!T input, ref Result!U output)
{
    input.match!((ref const SlonError error) { fail(error, output); }, (ref const T value) {
        k(value, output);
    });
}

void fmap(alias f, T, U)(scope ref const Result!T input, ref Result!U output)
{
    input.match!((ref const SlonError error) { fail(error, output); }, (ref const T value) {
        U mapped;
        f(value, mapped);
        ok(mapped, output);
    });
}

/// Effect concatenation is ordered and bounded. Overflow returns an error with
/// no next state or partial effect list exposed to the caller.
void concatenate(S)(scope ref const Plan!S first, scope ref const Plan!S second, ref Result!(Plan!S) output)
{
    if (first.effectCount > maxEffects || second.effectCount > maxEffects)
    {
        fail(ErrKind.capacity, 509, output);
        return;
    }
    if (second.effectCount > maxEffects - first.effectCount)
    {
        fail(ErrKind.capacity, 509, output);
        return;
    }
    Plan!S combined;
    combined.state = second.state;
    combined.effectCount = cast(ubyte)(first.effectCount + second.effectCount);
    foreach (size_t i; 0 .. first.effectCount)
        combined.effects[i] = first.effects[i];
    foreach (size_t i; 0 .. second.effectCount)
        combined.effects[first.effectCount + i] = second.effects[i];
    ok(combined, output);
}

void planBind(alias k, S, I)(scope ref const Plan!S plan, scope ref const I instruction, ref Result!(
        Plan!S) output)
{
    if (plan.effectCount > maxEffects)
    {
        fail(ErrKind.capacity, 509, output);
        return;
    }
    Result!(Plan!S) next;
    k(plan.state, instruction, next);
    next.match!((ref const SlonError error) { fail(error, output); }, (ref const Plan!S value) {
        concatenate(plan, value, output);
    });
}

void identityHandler(S, I)(scope ref const S state, scope ref const I instruction, ref Result!(Plan!S) output)
{
    Plan!S plan;
    pure_(state, plan);
    ok(plan, output);
}

void kleisli(alias f, alias g, S, I)(scope ref const S state, scope ref const I instruction, ref Result!(
        Plan!S) output)
{
    Result!(Plan!S) first;
    f(state, instruction, first);
    first.match!((ref const SlonError error) { fail(error, output); }, (ref const Plan!S plan) {
        planBind!g(plan, instruction, output);
    });
}
