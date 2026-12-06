/// Shared first-page wire dimensions, independent of runtime hash operations.
module aea.receipt_layout;

import aea.state : journalBytes;

enum size_t receiptCapacity = 16;
enum size_t receiptHeaderBytes = 112;
enum size_t receiptBytes = journalBytes + 64;
enum size_t receiptPageBytes = receiptHeaderBytes + receiptCapacity * receiptBytes;
