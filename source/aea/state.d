/// Persistent core and action metadata. Authentication, custody and receipt
/// persistence belong to the enclosing program, not to these pure transitions.
module aea.state;
import aea.bytes;
@safe pure nothrow @nogc:

enum size_t headerBytes=64, coreBytes=352, journalBytes=288;
enum StateStatus : ulong
{
    ok=0, length=500, schema=501, invalid=502, overflow=503, stale=504,
    phase=505, paused=506, deadline=507, budget=508, capacity=509,
}
enum Mode : ubyte {paused,active,conserve,hibernate,windDown,closed}
enum Phase : ubyte {idle,prepared,terminal}
enum Outcome : ubyte {none,successVerified,deadlineExceeded}
struct Core
{
    ulong revision=1;
    ubyte[32] agent,admin,treasury,journal,receipts,policyHash;
    ulong policyEpoch=1,nextSequence=1;
    Mode mode=Mode.paused,resumeMode=Mode.active;
    Phase phase;
    ubyte receiptSlots=16;
    ulong reserveFloor,actionCap,windowCap,windowSpent,windowStart,windowSlots;
    ulong lastAdmission,mandateEnd,reserved,activeSequence,archivedSequence;
    ulong totalSpent,totalEarned;
}
struct Journal
{
    ulong revision=1;
    ubyte[32] agent,intentHash,policyHash,capabilityHash,completionHash;
    Phase phase;
    Outcome outcome;
    ulong sequence,policyEpoch,preparedSlot,earliestSlot,deadlineSlot;
    ulong maximumDebit,maximumLocked,spent,received,completedSlot;
}
struct Policy
{
    ubyte[32] hash;
    ulong reserveFloor,actionCap,windowCap,windowSlots,lastAdmission,mandateEnd;
}
struct Intent
{
    ubyte[32] commitment,capability;
    ulong policyEpoch,sequence,earliestSlot,deadlineSlot,maximumDebit,maximumLocked;
}
/// A caller may supply this only after checking actual settlement accounts,
/// provenance and service postconditions. Text from a provider is not evidence.
struct Settlement
{
    ubyte[32] commitment;
    ulong spent,received;
    bool resourcesReleased;
}
private ulong read64(const(ubyte)[] b,size_t at)
{
    ulong v;foreach(size_t i;0..8)v|=cast(ulong)b[at+i]<<(8*i);return v;
}
private void put64(ubyte[] b,size_t at,ulong v)
{
    foreach(size_t i;0..8)b[at+i]=cast(ubyte)(v>>(8*i));
}
bool allZero(const(ubyte)[] b)
{
    uint v;foreach(x;b)v|=x;return v==0;
}
private bool add(ulong a,ulong b,ref ulong outValue)
{
    if(b>ulong.max-a)return false;outValue=a+b;return true;
}
private bool policyValid(ref const Policy p)
{
    return !allZero(p.hash[]) && p.windowSlots!=0 && p.actionCap<=p.windowCap &&
        p.lastAdmission<=p.mandateEnd && p.mandateEnd!=0;
}
private void policyOf(ref const Core c,ref Policy p)
{
    p=Policy(c.policyHash,c.reserveFloor,c.actionCap,c.windowCap,c.windowSlots,c.lastAdmission,c.mandateEnd);
}
StateStatus validateCore(ref const Core c)
{
    Policy p;policyOf(c,p);
    if(c.revision==0 || c.policyEpoch==0 || c.nextSequence==0 || !policyValid(p) ||
        allZero(c.agent[]) || allZero(c.admin[]) || allZero(c.treasury[]) || allZero(c.journal[]) || allZero(c.receipts[]) ||
        c.mode>Mode.closed || c.resumeMode==Mode.paused || c.resumeMode>=Mode.closed ||
        c.phase>Phase.terminal || c.receiptSlots>16 || c.windowSpent>c.windowCap || c.windowSpent>c.totalSpent ||
        c.archivedSequence>=c.nextSequence)return StateStatus.invalid;
    if(c.phase==Phase.idle)
    {if(c.reserved!=0 || c.activeSequence!=0 || c.nextSequence!=c.archivedSequence+1)return StateStatus.invalid;}
    else if(c.activeSequence==0 || c.activeSequence!=c.nextSequence-1 || c.receiptSlots==16)
        return StateStatus.invalid;
    if(c.phase!=Phase.idle && c.activeSequence!=c.archivedSequence+1)return StateStatus.invalid;
    if(c.mode==Mode.closed && c.phase!=Phase.idle)return StateStatus.invalid;
    return StateStatus.ok;
}
StateStatus validateJournal(ref const Journal j)
{
    if(j.revision==0 || allZero(j.agent[]) || j.phase>Phase.terminal || j.outcome>Outcome.deadlineExceeded)
        return StateStatus.invalid;
    if(j.phase==Phase.idle)
    {
        if(j.sequence || j.policyEpoch || j.preparedSlot || j.earliestSlot || j.deadlineSlot ||
            j.maximumDebit || j.maximumLocked || j.spent || j.received || j.completedSlot ||
            j.outcome!=Outcome.none || !allZero(j.intentHash[]) || !allZero(j.policyHash[]) ||
            !allZero(j.capabilityHash[]) || !allZero(j.completionHash[]))return StateStatus.invalid;
        return StateStatus.ok;
    }
    ulong exposure;
    if(!j.sequence || !j.policyEpoch || allZero(j.intentHash[]) || allZero(j.policyHash[]) ||
        allZero(j.capabilityHash[]) || j.earliestSlot<j.preparedSlot || j.deadlineSlot<j.earliestSlot ||
        !add(j.maximumDebit,j.maximumLocked,exposure) || j.spent>j.maximumDebit)
        return StateStatus.invalid;
    if(j.phase==Phase.prepared)
    {
        if(j.outcome!=Outcome.none || j.spent || j.received || j.completedSlot || !allZero(j.completionHash[]))
            return StateStatus.invalid;
    }
    else
    {
        if(j.completedSlot<j.preparedSlot || j.outcome==Outcome.none)return StateStatus.invalid;
        if(j.outcome==Outcome.successVerified &&
            (allZero(j.completionHash[]) || j.completedSlot<j.earliestSlot || j.completedSlot>j.deadlineSlot))
            return StateStatus.invalid;
        if(j.outcome==Outcome.deadlineExceeded && (j.completedSlot<=j.deadlineSlot || j.spent ||
            j.received || !allZero(j.completionHash[])))return StateStatus.invalid;
    }
    return StateStatus.ok;
}
StateStatus validatePair(ref const Core c,ref const Journal j)
{
    if(validateCore(c)!=StateStatus.ok || validateJournal(j)!=StateStatus.ok ||
        !equalBytes(c.agent[],j.agent[]) || c.phase!=j.phase)return StateStatus.invalid;
    if(c.phase==Phase.idle)return StateStatus.ok;
    ulong exposure;add(j.maximumDebit,j.maximumLocked,exposure);
    if(c.activeSequence!=j.sequence || c.policyEpoch!=j.policyEpoch || !equalBytes(c.policyHash[],j.policyHash[]) ||
        exposure>c.actionCap || j.preparedSlot>c.lastAdmission || j.deadlineSlot>c.mandateEnd ||
        (c.phase==Phase.prepared && j.maximumDebit>c.windowCap-c.windowSpent) ||
        (c.phase==Phase.prepared && c.reserved!=exposure) ||
        (c.phase==Phase.terminal && c.reserved!=0 && c.reserved!=exposure) ||
        (j.outcome==Outcome.successVerified && c.reserved!=0))return StateStatus.invalid;
    return StateStatus.ok;
}
private StateStatus readHeader(const(ubyte)[] b,ubyte kind,ref ulong revision,ref ubyte[32] agent)
{
    const size_t size=kind==1?coreBytes:journalBytes;
    if(b.length!=size)return StateStatus.length;
    enum ubyte[8] magic=[65,69,65,72,65,82,78,50];
    static foreach(i;0..8)if(b[i]!=magic[i])return StateStatus.schema;
    if(b[8]!=1 || b[9]!=0 || b[10]!=kind || b[11]!=0 || b[12]!=64 || b[13]!=0 ||
        !allZero(b[14..16]) || !allZero(b[60..64]))return StateStatus.schema;
    uint payload;foreach(size_t i;0..4)payload|=cast(uint)b[16+i]<<(8*i);
    if(payload!=size-headerBytes)return StateStatus.length;
    revision=read64(b,20);copyBytes(b[28..60],agent[]);return StateStatus.ok;
}
private void writeHeader(ubyte[] b,ubyte kind,ulong revision,ref const ubyte[32] agent)
{
    enum ubyte[8] magic=[65,69,65,72,65,82,78,50];
    static foreach(i;0..8)b[i]=magic[i];
    b[8]=1;b[10]=kind;b[12]=64;
    foreach(size_t i;0..4)b[16+i]=cast(ubyte)((b.length-headerBytes)>>(8*i));
    put64(b,20,revision);copyBytes(agent[],b[28..60]);
}
StateStatus decodeCore(const(ubyte)[] b,ref Core output)
{
    output=Core.init;Core c;
    auto status=readHeader(b,1,c.revision,c.agent);if(status!=StateStatus.ok)return status;
    if(!allZero(b[212..216]))return StateStatus.schema;
    copyBytes(b[64..96],c.admin[]);copyBytes(b[96..128],c.treasury[]);
    copyBytes(b[128..160],c.journal[]);copyBytes(b[160..192],c.receipts[]);
    c.policyEpoch=read64(b,192);c.nextSequence=read64(b,200);
    c.mode=cast(Mode)b[208];c.resumeMode=cast(Mode)b[209];c.phase=cast(Phase)b[210];c.receiptSlots=b[211];
    c.reserveFloor=read64(b,216);c.actionCap=read64(b,224);c.windowCap=read64(b,232);
    c.windowSpent=read64(b,240);c.windowStart=read64(b,248);c.windowSlots=read64(b,256);
    c.lastAdmission=read64(b,264);c.mandateEnd=read64(b,272);c.reserved=read64(b,280);
    c.activeSequence=read64(b,288);c.archivedSequence=read64(b,296);copyBytes(b[304..336],c.policyHash[]);
    c.totalSpent=read64(b,336);c.totalEarned=read64(b,344);
    status=validateCore(c);if(status==StateStatus.ok)output=c;return status;
}
StateStatus encodeCore(ref const Core c,ubyte[] output)
{
    if(output.length!=coreBytes)return StateStatus.length;
    auto status=validateCore(c);if(status!=StateStatus.ok)return status;
    // Stage all bytes before writing; output can alias caller storage.
    ubyte[coreBytes] b;writeHeader(b[],1,c.revision,c.agent);
    copyBytes(c.admin[],b[64..96]);copyBytes(c.treasury[],b[96..128]);
    copyBytes(c.journal[],b[128..160]);copyBytes(c.receipts[],b[160..192]);
    put64(b[],192,c.policyEpoch);put64(b[],200,c.nextSequence);
    b[208]=cast(ubyte)c.mode;b[209]=cast(ubyte)c.resumeMode;b[210]=cast(ubyte)c.phase;b[211]=c.receiptSlots;
    put64(b[],216,c.reserveFloor);put64(b[],224,c.actionCap);put64(b[],232,c.windowCap);
    put64(b[],240,c.windowSpent);put64(b[],248,c.windowStart);put64(b[],256,c.windowSlots);
    put64(b[],264,c.lastAdmission);put64(b[],272,c.mandateEnd);put64(b[],280,c.reserved);
    put64(b[],288,c.activeSequence);put64(b[],296,c.archivedSequence);copyBytes(c.policyHash[],b[304..336]);
    put64(b[],336,c.totalSpent);put64(b[],344,c.totalEarned);copyBytes(b[],output);return StateStatus.ok;
}
StateStatus decodeJournal(const(ubyte)[] b,ref Journal output)
{
    output=Journal.init;Journal j;
    auto status=readHeader(b,2,j.revision,j.agent);if(status!=StateStatus.ok)return status;
    if(!allZero(b[65..72]) || !allZero(b[273..280]))return StateStatus.schema;
    j.phase=cast(Phase)b[64];j.sequence=read64(b,72);j.policyEpoch=read64(b,80);
    j.preparedSlot=read64(b,88);j.earliestSlot=read64(b,96);j.deadlineSlot=read64(b,104);
    j.maximumDebit=read64(b,112);j.maximumLocked=read64(b,120);j.spent=read64(b,128);j.received=read64(b,136);
    copyBytes(b[144..176],j.intentHash[]);copyBytes(b[176..208],j.policyHash[]);
    copyBytes(b[208..240],j.capabilityHash[]);copyBytes(b[240..272],j.completionHash[]);
    j.outcome=cast(Outcome)b[272];j.completedSlot=read64(b,280);
    status=validateJournal(j);if(status==StateStatus.ok)output=j;return status;
}
StateStatus encodeJournal(ref const Journal j,ubyte[] output)
{
    if(output.length!=journalBytes)return StateStatus.length;
    auto status=validateJournal(j);if(status!=StateStatus.ok)return status;
    ubyte[journalBytes] b;writeHeader(b[],2,j.revision,j.agent);
    b[64]=cast(ubyte)j.phase;put64(b[],72,j.sequence);put64(b[],80,j.policyEpoch);
    put64(b[],88,j.preparedSlot);put64(b[],96,j.earliestSlot);put64(b[],104,j.deadlineSlot);
    put64(b[],112,j.maximumDebit);put64(b[],120,j.maximumLocked);put64(b[],128,j.spent);put64(b[],136,j.received);
    copyBytes(j.intentHash[],b[144..176]);copyBytes(j.policyHash[],b[176..208]);
    copyBytes(j.capabilityHash[],b[208..240]);copyBytes(j.completionHash[],b[240..272]);
    b[272]=cast(ubyte)j.outcome;put64(b[],280,j.completedSlot);copyBytes(b[],output);return StateStatus.ok;
}
private bool advance(ref Core c,ref Journal j)
{
    if(c.revision==ulong.max || j.revision==ulong.max)return false;
    ++c.revision;++j.revision;return true;
}
private StateStatus rollWindow(ref Core c,ulong slot)
{
    if(slot<c.windowStart)return StateStatus.stale;
    const ulong elapsed=slot-c.windowStart;
    if(elapsed>=c.windowSlots)
    {c.windowStart=slot-(elapsed%c.windowSlots);c.windowSpent=0;}
    return StateStatus.ok;
}
ulong freeCash(ref const Core c,ulong observedCash)
{
    if(observedCash<c.reserveFloor || observedCash-c.reserveFloor<c.reserved)return 0;
    return observedCash-c.reserveFloor-c.reserved;
}
/// All transitions leave both inputs unchanged on error. Observations must be
/// bound to authenticated accounts/clock by the program. No transition moves funds.
StateStatus prepare(ref Core core,ref Journal journal,ref const Intent intent,ulong slot,ulong observedCash)
{
    if(validatePair(core,journal)!=StateStatus.ok)return StateStatus.invalid;
    if(core.phase!=Phase.idle)return StateStatus.phase;
    if(core.mode!=Mode.active)return StateStatus.paused;
    if(intent.sequence!=core.nextSequence || intent.policyEpoch!=core.policyEpoch)return StateStatus.stale;
    if(slot>core.lastAdmission || intent.earliestSlot<slot || intent.deadlineSlot<intent.earliestSlot ||
        intent.deadlineSlot>core.mandateEnd)return StateStatus.deadline;
    if(allZero(intent.commitment[]) || allZero(intent.capability[]))return StateStatus.invalid;
    if(!core.receiptSlots)return StateStatus.capacity;
    if(core.nextSequence==ulong.max)return StateStatus.overflow;
    Core c=core;Journal j=journal;
    auto status=rollWindow(c,slot);if(status!=StateStatus.ok)return status;
    ulong exposure;
    if(!add(intent.maximumDebit,intent.maximumLocked,exposure))return StateStatus.overflow;
    if(observedCash<c.reserveFloor || exposure>c.actionCap || intent.maximumDebit>c.windowCap-c.windowSpent ||
        exposure>freeCash(c,observedCash))return StateStatus.budget;
    if(!advance(c,j))return StateStatus.overflow;
    c.phase=Phase.prepared;c.activeSequence=intent.sequence;++c.nextSequence;--c.receiptSlots;c.reserved=exposure;
    j.phase=Phase.prepared;j.sequence=intent.sequence;j.policyEpoch=intent.policyEpoch;
    j.preparedSlot=slot;j.earliestSlot=intent.earliestSlot;j.deadlineSlot=intent.deadlineSlot;
    j.maximumDebit=intent.maximumDebit;j.maximumLocked=intent.maximumLocked;
    j.intentHash=intent.commitment;j.capabilityHash=intent.capability;j.policyHash=c.policyHash;
    core=c;journal=j;return StateStatus.ok;
}
/// Run inside the SAME transaction as the verified effect; never use this to
/// bless a provider's claimed success in a later unauthenticated transaction.
StateStatus complete(ref Core core,ref Journal journal,ref const Settlement settled,ulong slot)
{
    if(validatePair(core,journal)!=StateStatus.ok)return StateStatus.invalid;
    if(core.phase!=Phase.prepared)return StateStatus.phase;
    if(core.mode==Mode.paused || core.mode==Mode.closed)return StateStatus.paused;
    if(slot<journal.earliestSlot || slot>journal.deadlineSlot)return StateStatus.deadline;
    if(!settled.resourcesReleased || allZero(settled.commitment[]) || settled.spent>journal.maximumDebit)
        return StateStatus.invalid;
    Core c=core;Journal j=journal;
    auto status=rollWindow(c,slot);if(status!=StateStatus.ok)return status;
    if(settled.spent>c.windowCap-c.windowSpent)return StateStatus.budget;
    if(!add(c.totalSpent,settled.spent,c.totalSpent) ||
        !add(c.totalEarned,settled.received,c.totalEarned) || !advance(c,j))return StateStatus.overflow;
    c.windowSpent+=settled.spent;c.reserved=0;c.phase=Phase.terminal;
    j.phase=Phase.terminal;j.outcome=Outcome.successVerified;j.completedSlot=slot;
    j.spent=settled.spent;j.received=settled.received;j.completionHash=settled.commitment;
    core=c;journal=j;return StateStatus.ok;
}
/// Absence of completion proves a missed deadline, never fraud or a callee error.
/// Keep the whole reservation until the caller verifies actual resource recovery.
StateStatus expire(ref Core core,ref Journal journal,ulong slot)
{
    if(validatePair(core,journal)!=StateStatus.ok)return StateStatus.invalid;
    if(core.phase!=Phase.prepared)return StateStatus.phase;
    if(slot<=journal.deadlineSlot)return StateStatus.deadline;
    Core c=core;Journal j=journal;
    if(!advance(c,j))return StateStatus.overflow;
    c.phase=Phase.terminal;j.phase=Phase.terminal;j.outcome=Outcome.deadlineExceeded;j.completedSlot=slot;
    core=c;journal=j;return StateStatus.ok;
}
/// Called only after account-bound cleanup proves all reserved resources free.
/// A failed synchronous CPI cannot supply a fabricated paid-expense receipt.
StateStatus recoverExpired(ref Core core,ref Journal journal)
{
    if(validatePair(core,journal)!=StateStatus.ok)return StateStatus.invalid;
    if(journal.outcome!=Outcome.deadlineExceeded || core.phase!=Phase.terminal)return StateStatus.phase;
    if(core.reserved==0)return StateStatus.stale;
    Core c=core;Journal j=journal;if(!advance(c,j))return StateStatus.overflow;
    c.reserved=0;core=c;journal=j;return StateStatus.ok;
}
/// The enclosing transaction MUST append the exact terminal journal to durable
/// receipt storage before committing this result. Slots are not reclaimed here.
StateStatus archive(ref Core core,ref Journal journal)
{
    if(validatePair(core,journal)!=StateStatus.ok)return StateStatus.invalid;
    if(core.phase!=Phase.terminal || core.reserved)return StateStatus.phase;
    Core c=core;Journal j=journal;if(!advance(c,j))return StateStatus.overflow;
    c.archivedSequence=j.sequence;c.activeSequence=0;c.phase=Phase.idle;
    const ulong revision=j.revision;j=Journal.init;j.revision=revision;j.agent=c.agent;
    core=c;journal=j;return StateStatus.ok;
}
/// Administrative authentication is deliberately outside this pure API.
StateStatus setPaused(ref Core core,bool paused)
{
    if(validateCore(core)!=StateStatus.ok)return StateStatus.invalid;
    if(core.mode==Mode.closed)return StateStatus.phase;
    if(paused==(core.mode==Mode.paused))return StateStatus.stale;
    if(core.revision==ulong.max)return StateStatus.overflow;
    if(paused){core.resumeMode=core.mode;core.mode=Mode.paused;}
    else core.mode=core.resumeMode;
    ++core.revision;return StateStatus.ok;
}
/// Configuring a fresh goal cannot extend the mandate or erase spend history.
/// Active/terminal journal records must be resolved and archived first.
StateStatus configure(ref Core core,ref const Policy policy,ulong slot)
{
    if(validateCore(core)!=StateStatus.ok || !policyValid(policy))return StateStatus.invalid;
    if(core.mode!=Mode.paused || core.phase!=Phase.idle)return StateStatus.phase;
    if(policy.mandateEnd>core.mandateEnd || policy.lastAdmission>core.lastAdmission ||
        policy.windowSlots!=core.windowSlots || policy.windowCap<core.windowSpent || slot>policy.lastAdmission || slot<core.windowStart)
        return StateStatus.invalid;
    if(core.policyEpoch==ulong.max || core.revision==ulong.max)return StateStatus.overflow;
    core.policyHash=policy.hash;core.reserveFloor=policy.reserveFloor;core.actionCap=policy.actionCap;
    core.windowCap=policy.windowCap;core.lastAdmission=policy.lastAdmission;core.mandateEnd=policy.mandateEnd;
    ++core.policyEpoch;++core.revision;return StateStatus.ok;
}

/// Public maintenance may update economic mode, but cannot lift an owner pause.
/// Crossing last admission is irreversible wind-down; deposits cannot extend it.
StateStatus coordinate(ref Core core,ulong slot,ulong observedCash)
{
    if(validateCore(core)!=StateStatus.ok)return StateStatus.invalid;
    if(core.mode==Mode.closed)return StateStatus.phase;
    Core c=core;auto status=rollWindow(c,slot);if(status!=StateStatus.ok)return status;
    Mode economic=c.mode==Mode.paused?c.resumeMode:c.mode;
    if(slot>c.lastAdmission || economic==Mode.windDown)economic=Mode.windDown;
    else if(observedCash<c.reserveFloor || observedCash-c.reserveFloor<c.reserved)economic=Mode.hibernate;
    else if(freeCash(c,observedCash)==0)economic=Mode.conserve;
    else economic=Mode.active;
    if(c.mode==Mode.paused)c.resumeMode=economic;else c.mode=economic;
    if(c.revision==ulong.max)return StateStatus.overflow;
    ++c.revision;core=c;return StateStatus.ok;
}
