/// Test ABI for persistent state codecs and transitions; no account authority,
/// settlement verification, custody, scheduling or autonomous execution.
module state_entry;
import aea.state;
import aea.bytes;
extern(C) void sol_set_return_data(const(ubyte)* data,ulong length) nothrow @nogc;
private ulong read64(const(ubyte)[] bytes,size_t at) @safe pure nothrow @nogc
{
    ulong v;foreach(size_t i;0..8)v|=cast(ulong)bytes[at+i]<<(8*i);return v;
}
private StateStatus run(const(ubyte)[] bytes,ubyte[] output) @safe pure nothrow @nogc
{
    enum size_t fixed=17+coreBytes+journalBytes;
    if(bytes.length<fixed)return StateStatus.length;
    Core c;Journal j;
    auto status=decodeCore(bytes[17..17+coreBytes],c);if(status!=StateStatus.ok)return status;
    status=decodeJournal(bytes[17+coreBytes..fixed],j);if(status!=StateStatus.ok)return status;
    status=validatePair(c,j);if(status!=StateStatus.ok)return status;
    const ulong slot=read64(bytes,1),cash=read64(bytes,9);
    auto tail=bytes[fixed..$];
    switch(bytes[0])
    {
        case 0:if(tail.length)return StateStatus.length;break;
        case 1:
            if(tail.length!=112)return StateStatus.length;
            Intent i;copyBytes(tail[0..32],i.commitment[]);copyBytes(tail[32..64],i.capability[]);
            i.policyEpoch=read64(tail,64);i.sequence=read64(tail,72);i.earliestSlot=read64(tail,80);
            i.deadlineSlot=read64(tail,88);i.maximumDebit=read64(tail,96);i.maximumLocked=read64(tail,104);
            status=prepare(c,j,i,slot,cash);break;
        case 2:
            if(tail.length!=49)return StateStatus.length;
            if(tail[48]>1)return StateStatus.invalid;
            Settlement s;copyBytes(tail[0..32],s.commitment[]);s.spent=read64(tail,32);s.received=read64(tail,40);
            s.resourcesReleased=tail[48]==1;status=complete(c,j,s,slot);break;
        case 3:if(tail.length)return StateStatus.length;status=expire(c,j,slot);break;
        case 4:if(tail.length)return StateStatus.length;status=recoverExpired(c,j);break;
        case 5:if(tail.length)return StateStatus.length;status=archive(c,j);break;
        case 6:
            if(tail.length!=1)return StateStatus.length;
            if(tail[0]>1)return StateStatus.invalid;
            status=setPaused(c,tail[0]==1);break;
        case 7:if(tail.length)return StateStatus.length;status=coordinate(c,slot,cash);break;
        case 8:
            if(tail.length!=80)return StateStatus.length;
            Policy p;copyBytes(tail[0..32],p.hash[]);p.reserveFloor=read64(tail,32);p.actionCap=read64(tail,40);
            p.windowCap=read64(tail,48);p.windowSlots=read64(tail,56);p.lastAdmission=read64(tail,64);p.mandateEnd=read64(tail,72);
            status=configure(c,p,slot);break;
        default:return StateStatus.schema;
    }
    if(status!=StateStatus.ok)return status;
    status=validatePair(c,j);if(status!=StateStatus.ok)return status;
    status=encodeCore(c,output[0..coreBytes]);if(status!=StateStatus.ok)return status;
    return encodeJournal(j,output[coreBytes..coreBytes+journalBytes]);
}
extern(C) ulong entrypoint(ubyte* input) @system nothrow @nogc
{
    // Test loader envelope: zero accounts, bounded instruction, program ID.
    // As for other raw entrypoints, the runtime must map the complete envelope.
    if(read64(input[0..8],0)!=0)return 101;
    const ulong n=read64(input[8..16],0);if(n>1024)return cast(ulong)StateStatus.length;
    ubyte[coreBytes+journalBytes] output;
    const status=run(input[16..16+cast(size_t)n],output[]);
    if(status==StateStatus.ok)sol_set_return_data(output.ptr,output.length);
    return cast(ulong)status;
}
