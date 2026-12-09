# Status codes

Every status enum owns a block of codes. `tests/status_ranges_test.d` fails if two enums return the same nonzero code, or if an enum is missing from this table. Zero always means success.

`JobStatus` and `OracleAbandonStatus` share 1100 to 1106 on purpose. They come from different instructions, so the opcode says which one a caller got. Any other overlap is a bug.

Take the next free block of ten when you add an enum, then add its row here.

| Enum | First | Last |
| --- | --- | --- |
| Status | 1 | 7 |
| DecodeStatus | 200 | 205 |
| WireStatus | 300 | 303 |
| CpiStatus | 400 | 409 |
| StateStatus | 500 | 509 |
| PersistenceStatus | 600 | 606 |
| ReceiptStatus | 620 | 624 |
| CreationStatus | 640 | 647 |
| SnapshotStatus | 660 | 667 |
| RegistryStatus | 680 | 684 |
| DiscoveryStatus | 700 | 709 |
| ProbeStatus | 720 | 725 |
| JsonStatus | 760 | 768 |
| DescriptorStatus | 780 | 786 |
| ExecutableStatus | 800 | 806 |
| AttemptStatus | 820 | 829 |
| CapabilityStatus | 840 | 847 |
| ToolStatus | 860 | 870 |
| ReadActionStatus | 880 | 889 |
| OracleStatus | 960 | 965 |
| OracleRequestStatus | 980 | 986 |
| OracleCloseStatus | 1000 | 1005 |
| OracleIntentStatus | 1020 | 1027 |
| OracleActionStatus | 1040 | 1045 |
| OracleFundingStatus | 1060 | 1062 |
| OraclePrepareStatus | 1080 | 1088 |
| JobStatus | 1100 | 1111 |
| OracleAbandonStatus | 1100 | 1106 |
| OracleIssueStatus | 1120 | 1128 |
| OracleCleanupStatus | 1140 | 1150 |
| DecisionStatus | 1160 | 1171 |
| ChoiceStatus | 1180 | 1188 |
| WorkerStatus | 1200 | 1208 |
