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
    input.match!((SlonError error) { fail(error, output); }, (ref const T value) { k(value, output); });
}

void fmap(alias f, T, U)(scope ref const Result!T input, ref Result!U output)
{
    input.match!((SlonError error) { fail(error, output); }, (ref const T value) {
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
    next.match!((SlonError error) { fail(error, output); }, (ref const Plan!S value) {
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
    first.match!((SlonError error) { fail(error, output); }, (ref const Plan!S plan) {
        planBind!g(plan, instruction, output);
    });
}
