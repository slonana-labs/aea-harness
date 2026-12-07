/// Zero-status arrow composition for account interpreters. Sequencing, the
/// predicate lift and bounded traversal live here so adapters stay expressions.
/// An arrow may fill an observation destination passed by reference.
module aea.steps;

/// Runs each arrow on the same arguments and yields the first nonzero status.
template inOrder(arrows...)
{
    pragma(inline, true)
    ulong inOrder(Args...)(auto ref Args args)
    {
        static if (arrows.length == 0)
            return 0;
        else
        {
            static assert(!is(typeof(arrows[0](args)) == bool),
                    "inOrder takes status steps; lift a predicate with check");
            const ulong status = arrows[0](args);
            return status != 0 ? status : aea.steps.inOrder!(arrows[1 .. $])(args);
        }
    }
}

/// Lifts a predicate to an arrow that fails with one fixed status.
template check(alias predicate, ulong detail)
{
    pragma(inline, true)
    ulong check(Args...)(auto ref Args args)
    {
        static assert(is(typeof(predicate(args)) == bool), "check takes a predicate");
        return predicate(args) ? 0 : detail;
    }
}

/// Bounded traversal over 0 .. count for steps that only fill destinations.
template eachIndex(alias step)
{
    pragma(inline, true)
    void eachIndex(Args...)(size_t count, auto ref Args args)
    {
        size_t index;
        while (index < count)
            step(index++, args);
    }
}

/// Short-circuit universal quantifier over 0 .. count. A step that folds
/// receives its accumulator among the arguments.
template allIndices(alias step)
{
    pragma(inline, true)
    bool allIndices(Args...)(size_t count, auto ref Args args)
    {
        size_t index;
        static assert(is(typeof(step(index, args)) == bool), "allIndices takes a predicate");
        while (index < count && step(index, args))
            ++index;
        return index == count;
    }
}

/// Publishes through `publish` only when accepted and yields the same answer.
/// A publisher returns nothing, so it cannot be mistaken for a check.
template whenTrue(alias publish)
{
    pragma(inline, true)
    bool whenTrue(Args...)(bool accepted, auto ref Args args)
    {
        static assert(is(typeof(publish(args)) == void), "a publisher returns nothing");
        if (accepted)
            publish(args);
        return accepted;
    }
}

/// Publishes through `publish` only for a zero status and yields that status.
template whenOk(alias publish)
{
    pragma(inline, true)
    ulong whenOk(Status, Args...)(Status status, auto ref Args args) if (!is(Status == bool))
    {
        static assert(is(typeof(publish(args)) == void), "a publisher returns nothing");
        if (status == 0)
            publish(args);
        return status;
    }
}
