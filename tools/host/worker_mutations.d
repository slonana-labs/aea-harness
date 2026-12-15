/// Deliberate defects in the worker adapter. Each must turn the compiled checks red.
module host.worker_mutations;

import std.algorithm : any, canFind, count, filter;
import std.array : array, replace;
import std.exception : enforce;

struct Mutation
{
    string rule, file, from, to;
    /// Each entry must be part of at least one failing case name.
    string[] kills;
    /// Further edits to the same file as from, to pairs, each applied once after the first.
    string[] more;
}

private enum accounts = "source/aea/worker_job_accounts.d", trust = "source/aea/worker_job_trust.d",
    transport = "source/aea/worker_job_transport.d", admission = "source/aea/worker_job.d",
    snapshot = "source/aea/snapshot.d";

immutable Mutation[] workerMutations = [
    Mutation("kernel upgrade authority is accepted", trust, "&& bytes[d + 12] == 0",
            "&& bytes[d + 12] <= 1", ["kernel with an upgrade authority"]),
    Mutation("kernel deployed in the current slot is accepted", trust,
            "context.slot > workerNumber(bytes, d + 4)",
            "context.slot >= workerNumber(bytes, d + 4)", ["kernel deployed in this slot"]),
    Mutation("ProgramData may be longer than the pinned image", trust,
            "data.dataLength == workerKernelBytes + 45",
            "data.dataLength >= workerKernelBytes + 45", ["one byte longer than the pin"]),
    Mutation("kernel image hash is not compared", trust,
            "return hashParts(input, actual) && equalBytes(actual[], expected[]);",
            "return hashParts(input, actual);", [
        "one kernel byte differs", "last kernel byte differs"
    ]),
    Mutation("treasury floor excludes the exact balance", accounts,
            "context.cash + context.job.meta.price >= context.treasuryFloor",
            "context.cash + context.job.meta.price > context.treasuryFloor",
            ["offered job at the exact treasury and job floors"]),
    Mutation("treasury floor is one lamport lower", accounts,
            "context.cash + context.job.meta.price >= context.treasuryFloor",
            "context.cash + context.job.meta.price + 1 >= context.treasuryFloor",
            ["treasury one lamport under the floor"]),
    Mutation("administrator signature is optional", accounts, "&& account.signer == admin &&",
            "&& (admin || !account.signer) &&", ["administrator did not sign"]),
    Mutation("ProgramData must be nonexecutable again", accounts,
            "(index == 4 || account.executable == (index == 3))",
            "account.executable == (index == 3)", ["as Slonana presents it"]),
    Mutation("job owner is not checked", accounts,
            "&& owner(bytes, context, context.jobIndex, context.layout.keys[3]);", ";",
            ["job not owned by the kernel"]),
    Mutation("the loaded job's content hashes are not verified", accounts,
            "&& verifyJobHashes(context.job) == JobStatus.ok;", "&& true;",
            ["job input differs from its recorded hash"]),
    Mutation("worker address may be owned by a program", accounts,
            "&& emptyWallet(bytes, context, context.workerIndex);", ";",
            ["worker address owned by a program"]),
    Mutation("action revision is not compared", accounts,
            "&& workerNumber(wire, 12) == context.state.journal.revision;", ";",
            ["stale action revision"]),
    Mutation("protected accounts are not compared after a kernel call", transport,
            "protectedDigest[], context.protectedHash[])", "protectedDigest[], protectedDigest[])", [
        "worker address credited", "deployment header edited", "agent core edited"
    ]),
    Mutation("job record is not compared with the planned state", transport,
            "const matched = actual.meta == expected.state &&", "const matched =",
            ["acceptance backdated"]),
    Mutation("balances are not compared after a kernel call", transport,
            "&& expectedBalances(bytes, context, expected);", ";", ["payment moved during accept"]),
    Mutation("deadline may equal the kernel's acceptance limit", admission,
            "input.policy.deadline < input.offered.meta.acceptBy",
            "input.policy.deadline <= input.offered.meta.acceptBy",
            ["deadline at the kernel's acceptance limit"]),
    Mutation("minimum profit is one lamport lower", admission,
            "return profit >= input.policy.minimumProfit;",
            "return profit + 1 >= input.policy.minimumProfit;",
            ["profit one lamport under the minimum"]),
    Mutation("job balance excludes the exact price", admission,
            "input.observed.jobBalance - storageFloor(input) >= input.offered.meta.price",
            "input.observed.jobBalance - storageFloor(input) > input.offered.meta.price",
            ["offered job at the exact treasury and job floors"]),
    Mutation("execution is allowed in the slot of preparation", snapshot,
            "slot < journal.earliestSlot ||", "slot + 1 < journal.earliestSlot ||",
            ["slot of preparation"]),
    Mutation("execution is allowed one slot past the deadline", snapshot,
            "|| slot > journal.deadlineSlot)", "|| slot > journal.deadlineSlot + 1)",
            ["one slot past the deadline"]),
];

/// The source with exactly one occurrence of each edit replaced.
string mutated(string source, ref const Mutation mutation)
{
    enforce(mutation.more.length % 2 == 0, mutation.rule ~ ": the extra edits come in pairs");
    string text = source;
    const edits = [mutation.from, mutation.to] ~ mutation.more;
    for (size_t i = 0; i < edits.length; i += 2)
    {
        enforce(text.count(edits[i]) == 1, mutation.rule ~ ": the text to break must occur once in "
                ~ mutation.file);
        text = text.replace(edits[i], edits[i + 1]);
    }
    enforce(text != source, mutation.rule ~ ": the break changes nothing in " ~ mutation.file);
    return text;
}

/// The expected cases no failure mentions. Empty means the defect was caught where intended.
string[] survivors(ref const Mutation mutation, const(string)[] failures)
{
    return mutation.kills.filter!(name => !failures.any!(failure => failure.canFind(name))).array.dup;
}
