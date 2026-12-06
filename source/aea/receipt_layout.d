/// Shared first-page wire dimensions, independent of runtime hash operations.
module aea.receipt_layout;

import aea.action_layout : actionRecordBytes;
import aea.loader : reallocBytes;

enum size_t receiptCapacity = 6;
enum size_t receiptHeaderBytes = 112;
enum size_t receiptBytes = actionRecordBytes + 64;
enum size_t receiptPageBytes = receiptHeaderBytes + receiptCapacity * receiptBytes;

static assert(receiptPageBytes <= reallocBytes);
