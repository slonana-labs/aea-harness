/// Full action record dimensions, independent of runtime hashing.
module aea.action_layout;

import aea.state : headerBytes, journalBytes;
import aea.snapshot : snapshotBytes;

enum size_t actionRecordBytes = headerBytes + journalBytes + snapshotBytes;
enum size_t actionSnapshotOffset = headerBytes + journalBytes;
