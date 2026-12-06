module creation_test;

import aea.creation_policy;
import aea.handler;
import aea.slonad;
import aea.state;
import std.stdio : writeln;

CreationInput initial()
{
    CreationInput input;
    input.program[] = 42;
    input.origin[] = 2;
    input.agent[] = 1;
    input.journal[] = 4;
    input.receipts[] = 5;
    input.treasury[] = 3;
    input.policy.hash[] = 6;
    input.policy.reserveFloor = 20_000;
    input.policy.actionCap = 10_000;
    input.policy.windowCap = 40_000;
    input.policy.windowSlots = 20;
    input.policy.lastAdmission = 1000;
    input.policy.mandateEnd = 1100;
    input.slot = 105;
    input.rentPerByte = 35;
    input.treasuryTarget = 100_000;
    input.maximumDebit = 1_000_000;
    input.payerBalance = 2_000_000;
    input.discoveryPage[] = 9;
    input.discoveryInterval = 20;
    return input;
}

int main()
{
    const AgentState absent;
    size_t checks;
    enum ulong[5] required = [33_600, 109_760, 648_480, 100_000, 44_800];
    foreach (ulong prefund; [0UL, 1, 10_000, 50_000, 500_000, ulong.max])
        foreach (ulong cap; [0UL, 1, 936_639, 936_640, 1_000_000, ulong.max])
            foreach (ulong wallet; [
                0UL, 1, 936_639, 936_640, 936_641, 945_600, 2_000_000, ulong.max
    ])
            {
                auto input = initial();
                input.balances[] = prefund;
                input.maximumDebit = cap;
                input.payerBalance = wallet;
                ulong needed;
                foreach (amount; required)
                    needed += amount > prefund ? amount - prefund : 0;
                const bool affordable = needed <= cap && needed <= wallet;
                bool admitted = affordable;
                if (affordable && needed != 0)
                {
                    const remaining = wallet - needed;
                    if (remaining != 0 && remaining < 8960)
                        admitted = false;
                }
                Result!(Plan!AgentState) result;
                creationHandler(absent, input, result);
                const accepted = result.match!((SlonError _) => false, (ref const Plan!AgentState plan) {
                    assert(plan.effectCount == 5 && plan.state.core.mode == Mode.paused);
                    assert(plan.state.core.receiptSlots == 6);
                    assert(plan.state.core.totalEarned == 0 && plan.state.core.totalSpent == 0);
                    ulong total;
                    foreach (size_t i; 0 .. 5)
                    {
                        assert(plan.effects[i].tag == FxTag.provisionAccount && plan.effects[i].a == i);
                        total += plan.effects[i].b;
                    }
                    assert(total == needed);
                    return true;
                });
                assert(accepted == admitted, "funding admission model");
                checks++;
            }
    foreach (size; [0UL, 352UL, 512UL, 1440UL, 9136UL])
    {
        ulong rent;
        const ulong maximumRate = (1UL << 53) / (size + 128);
        assert(creationRent(size, maximumRate, rent));
        assert(rent == (size + 128) * maximumRate * 2);
        assert(!creationRent(size, maximumRate + 1, rent) && rent == 0);
        checks++;
    }
    auto input = initial();
    AgentState present = absent;
    present.core.agent[] = 1;
    Result!(Plan!AgentState) result;
    creationHandler(present, input, result);
    assert(result.match!((SlonError e) => e.detail == CreationStatus.account,
            (ref const Plan!AgentState _) => false));
    checks++;
    writeln("PASS ", checks, " pure creation checks; top-ups, debit caps, rent arithmetic and no reset");
    return 0;
}
