'use strict';
// ════════════════════════════════════════════════════════════════════════════
// archive-budget.js — aggregate archive-expansion budget
//
// Each archive renderer enforces its own per-archive caps via
// `PARSER_LIMITS.MAX_ENTRIES` (10 k rows) and the per-file cap on what a
// member's read really unpacks. Those caps are *single-renderer* invariants: one ZIP central
// directory cannot enumerate more than 10 k rows. They do nothing about the
// **recursive drill-down** case where a top-level ZIP contains a JAR that
// contains an MSIX that contains a 7z — each level individually within its
// own cap, but the user's memory and patience burn through the chain.
//
// `ArchiveBudget` closes that gap by aggregating across every archive
// renderer in the recursion. One budget per top-level load (a new object
// for each, `App._loadBudgetsHold`; drill-down loads share it — the
// recursion intentionally shares a single budget — and a hidden workspace
// view keeps its own). When either cap trips, archive renderers stop
// appending rows, set their local `truncated` flag, and surface a single
// `IOC.INFO` row in the sidebar pointing at the cap that fired.
//
// The two caps live in `PARSER_LIMITS` (constants.js) and are deliberately
// generous so legitimate fat archives aren't false-positively truncated:
//   * `MAX_AGGREGATE_ENTRIES`           (default 50 000) — rows listed
//   * `MAX_AGGREGATE_DECOMPRESSED_BYTES` (default 256 MiB) — bytes actually
//     decoded to extract members, not the sizes their headers declare. A
//     listing passes 0 bytes (a large archive lists in full); a reader
//     that decodes a member charges what it decoded with `decoded(n)`, and
//     extraction stops once the bytes are spent (the member's row says
//     'limit'). Spent bytes never stop a listing.
//
// Contract:
//   * `reset()` — restores the budget to full and clears any prior
//     `reason`. The App never resets a load's budget in place (a listing
//     of a hidden file still holds it): a top-level load gets a new one.
//     Drill-downs MUST NOT call this.
//   * `consume(n, bytes)` — call before pushing each archive row, with
//     `bytes` 0. Returns `true` when the budget is still healthy, `false`
//     once it has just become exhausted (or was already exhausted). The
//     first call that causes exhaustion latches `reason` to a short
//     human-readable string; subsequent calls keep the same string so the
//     row count surfaced to the analyst is the row that actually
//     triggered the cap.
//   * `decoded(n)` — `n` bytes were decoded to extract members. False once
//     the decoded bytes pass the cap (`bytesLeft` is then 0); `decodedReason`
//     says so. Does not latch `reason`.
//   * `lane()` — a budget that charges this one and counts what this one
//     took through it, nothing it refused (a reader's, to say what one
//     read charged).
//   * `giveBack({ entries, bytes, latch })` — what a thrown-away run of
//     the contents scan charged, given back (`epoch` counts resets).
//   * `loan()` — this budget, to be held by a reader that must never
//     reset or keep it: charged and read as this one is until it is
//     `cut()`, then a budget of its own (the contents scan's, put on the
//     App for one analysis: src/app/app-inner-scan.js).
//   * `bytesLeft` (getter) — decoded bytes still allowed.
//   * `exhausted` (getter) — boolean.
//   * `reason`    (getter) — string; empty when not exhausted.
//
// Usage pattern in an archive renderer:
//
//   const budget = app && app._archiveBudget;
//   for (const e of centralDir) {
//     if (budget && !budget.consume(1, 0)) {
//       truncated = true;
//       break;
//     }
//     entries.push(...);
//   }
//   if (truncated && budget && budget.exhausted) {
//     pushIOC(findings, { type: IOC.INFO, value: budget.reason, severity: 'info' });
//   }
//
// The class is deliberately tiny — no event emitters, no listener machinery.
// The only state is `_entries`, `_bytes`, `_reason`. Renderers consult it
// inline; they own the IOC.INFO surfacing because the wording differs by
// container ("ZIP central directory truncated" vs. "7z entry stream
// truncated"). The shared *content* of the IOC.INFO comes from `reason`.
// ════════════════════════════════════════════════════════════════════════════

class ArchiveBudget {
  /** `parent`: a lane (`lane()`), which charges the parent. */
  constructor(parent) {
    this._entries = 0;
    this._bytes = 0;
    this._reason = '';
    this.parent = parent instanceof ArchiveBudget ? parent : null;
    // How many times a charge latched `reason` (`consume`; a lane's,
    // through it), given back with what it charged.
    this.latched = 0;
    this._resets = 0;
  }

  // Goes up with each reset of this budget or of one it charges: what was
  // charged before one is not given back after it (`giveBack`,
  // InnerFiles.account).
  get epoch() { return this._resets + (this.parent ? this.parent.epoch : 0); }

  reset() {
    this._entries = 0;
    this._bytes = 0;
    this._reason = '';
    this._resets++;
  }

  // A lane: a budget that charges this one exactly as a charge of this
  // one would (the same caps, what is left, the same words), and counts
  // in its own `entries` and `bytes` what went through it, so a reader can
  // say what one read of a member charged (InnerFiles.counted).
  lane() { return new ArchiveBudget(this); }

  // A loan: this budget as a holder sees it, the same in all it reads and
  // charges (its entries, bytes, epoch, what it says), until `cut()`: from
  // then on a budget of its own, holding what this one had spent at the
  // cut, so whatever still draws on it is bounded as it was, and nothing
  // charged or reset through it reaches this one again. A reset of a loan
  // cuts it first.
  loan() { return new ArchiveBudgetLoan(this); }

  // Lent: the budget a loan stands for, until it is cut (else null).
  get lent() { return null; }

  // `d.entries` and `d.bytes` that were charged here are given back: the
  // contents scan's run that charged them was thrown away, and a run that
  // starts again charges them again (src/app/app-inner-scan.js). Never
  // below nothing. A cap latched (`reason`) stays, unless one of those
  // charges latched it (`d.latch`): the next row is then measured again.
  giveBack(d) {
    if (!d) return;
    const e = Number.isFinite(d.entries) && d.entries > 0 ? d.entries : 0;
    const b = Number.isFinite(d.bytes) && d.bytes > 0 ? d.bytes : 0;
    this._entries = Math.max(0, this._entries - e);
    this._bytes = Math.max(0, this._bytes - b);
    if (Number.isFinite(d.latch) && d.latch > 0) this._reason = '';
  }

  /**
   * Account for a single about-to-be-pushed archive row.
   * @param {number} entries  number of entries (typically 1)
   * @param {number} bytes    0 for a listed row (declared sizes count
   *                          entries only); bytes decoded otherwise
   * @returns {boolean}       true → still under budget, push the row.
   *                          false → exhausted, do NOT push. The caller
   *                                  should set its local `truncated` flag,
   *                                  break the enumeration loop, and surface
   *                                  `this.reason` as a single `IOC.INFO`
   *                                  row.
   */
  consume(entries, bytes) {
    if (this.parent) {
      // What the parent took, which is nothing once its cap is latched.
      const p = this.parent, e0 = p.entries, b0 = p.bytes, l0 = p.latched;
      const ok = p.consume(entries, bytes);
      this._entries += Math.max(0, p.entries - e0);
      this._bytes += Math.max(0, p.bytes - b0);
      this.latched += Math.max(0, p.latched - l0);
      return ok;
    }
    if (this._reason) return false;       // already exhausted — short-circuit.
    const e = (entries | 0) > 0 ? (entries | 0) : 0;
    const b = Number.isFinite(bytes) && bytes > 0 ? Math.floor(bytes) : 0;
    const limits = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS) || {};
    const capE = limits.MAX_AGGREGATE_ENTRIES           || 50_000;
    const capB = limits.MAX_AGGREGATE_DECOMPRESSED_BYTES || (256 * 1024 * 1024);

    // Tentatively advance the counters. If either cap is breached we latch
    // `_reason` and reject the row. We deliberately do NOT roll the
    // counters back — once a cap fires the budget stays exhausted for the
    // rest of the load, which is the whole point.
    this._entries += e;
    this._bytes   += b;

    if (this._entries > capE) {
      this.latched++;
      this._reason =
        `Aggregate archive-entry budget exhausted at ${String(capE).replace(/\B(?=(\d{3})+(?!\d))/g, ',')} entries — ` +
        `further nested-archive rows skipped to bound memory.`;
      return false;
    }
    // Bytes decoded for members (`decoded`) never stop a listing: only a
    // row that brings bytes of its own trips this cap.
    if (b > 0 && this._bytes > capB) {
      const mib = Math.round(capB / (1024 * 1024));
      this.latched++;
      this._reason =
        `Aggregate decompressed-bytes budget exhausted at ${mib} MiB — ` +
        `further nested-archive rows skipped to bound memory.`;
      return false;
    }
    return true;
  }

  /**
   * Bytes decoded to extract members (decompressed output, what a solid
   * stream is decoded through to reach a member included).
   * @param {number} n
   * @returns {boolean} false once the decoded bytes are past the cap.
   */
  decoded(n) {
    if (this.parent) {
      const p = this.parent, b0 = p.bytes;
      const ok = p.decoded(n);
      this._bytes += Math.max(0, p.bytes - b0);
      return ok;
    }
    const b = Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
    this._bytes += b;
    return this._bytes <= ArchiveBudget._byteCap();
  }

  static _byteCap() {
    const limits = (typeof PARSER_LIMITS !== 'undefined' && PARSER_LIMITS) || {};
    return limits.MAX_AGGREGATE_DECOMPRESSED_BYTES || (256 * 1024 * 1024);
  }

  get bytesLeft() { return this.parent ? this.parent.bytesLeft : Math.max(0, ArchiveBudget._byteCap() - this._bytes); }
  get decodedReason() {
    if (this.parent) return this.parent.decodedReason;
    if (this.bytesLeft > 0) return '';
    return `the archive budget of ${Math.round(ArchiveBudget._byteCap() / (1024 * 1024))} MiB decoded for the opened file and everything in it is spent`;
  }

  // What it has spent, and that again: a file of the contents scan whose
  // analysis a stop cut short is analysed again, on resume, under what
  // the budget had left before it (src/app/app-inner-scan.js).
  snapshot() { return { entries: this._entries, bytes: this._bytes, reason: this._reason }; }
  restore(s) {
    if (!s) return;
    this._entries = s.entries;
    this._bytes = s.bytes;
    this._reason = s.reason;
  }

  get exhausted() { return this.parent ? this.parent.exhausted : !!this._reason; }
  get reason()    { return this.parent ? this.parent.reason : this._reason; }
  get entries()   { return this._entries; }
  get bytes()     { return this._bytes; }
}

// `ArchiveBudget.loan()`. Every field the class keeps is read and written
// on the budget it stands for (`_to`), so every method of the class acts
// on that budget, exactly; `cut()` swaps `_to` for a copy of it.
class ArchiveBudgetLoan extends ArchiveBudget {
  constructor(to) {
    super();
    this._to = to;
    this._cut = false;
  }

  get lent() { return this._cut ? null : this._to; }
  get isCut() { return this._cut; }

  cut() {
    if (this._cut) return;
    let top = this._to;
    while (top.parent) top = top.parent;
    const c = new ArchiveBudget();
    c._entries = top._entries;
    c._bytes = top._bytes;
    c._reason = top._reason;
    c.latched = top.latched;
    // Past every epoch it was seen at: nothing charged through it before
    // the cut is given back to it after.
    c._resets = this._to.epoch + 1;
    this._to = c;
    this._cut = true;
  }

  reset() {
    this.cut();
    this._to.reset();
  }
}
for (const k of ['_entries', '_bytes', '_reason', 'parent', 'latched', '_resets']) {
  // The base constructor's own writes come before `_to` is set: dropped.
  Object.defineProperty(ArchiveBudgetLoan.prototype, k, {
    get() { return this._to ? this._to[k] : undefined; },
    set(v) { if (this._to) this._to[k] = v; },
    configurable: true,
  });
}

// Browser-side global so renderers can read `app._archiveBudget` without an
// ES-module import (Loupe ships as one concatenated `<script>`).
if (typeof window !== 'undefined') window.ArchiveBudget = ArchiveBudget;
