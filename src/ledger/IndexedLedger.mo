/// IndexedLedger.mo — Self-Indexed ICRC-1/ICRC-2/ICRC-3/ICRC-10 Token Ledger
///
/// This actor constitutes the entry point of the ICRC-ME ledger. It composes
/// eleven internal modules into a single canister that provides full ICRC
/// compliance; account-level transaction indexing; Merkle inclusion proofs;
/// and cycle drain protection. The separate index canister required by the
/// reference architecture is eliminated; its function is absorbed here via
/// a Region-backed account index that incurs zero garbage collection overhead
/// regardless of the number of accounts or accumulated blocks.
///
/// All state survives canister upgrades via Enhanced Orthogonal Persistence.

import Principal "mo:core/Principal";
import Nat "mo:core/Nat";
import Nat8 "mo:core/Nat8";
import Nat64 "mo:core/Nat64";
import Int "mo:core/Int";
import Blob "mo:core/Blob";
import List "mo:core/List";
import Map "mo:core/Map";
import Time "mo:core/Time";
import Timer "mo:core/Timer";
import Cycles "mo:core/Cycles";
import Error "mo:core/Error";

import Array "mo:core/Array";

import Sha256 "mo:sha2/Sha256";

import T "Types";
import Bal "RegionBalances";
import Allow "Allowances";
import BLog "BlockLog";
import Cert "CertifiedTree";
import Archive "Archive";

shared(initMsg) persistent actor class IndexedLedger(args : T.InitArgs) = self {

  // ═══════════════════════════════════════════════════════
  //  CORE STATE — stable records (survive upgrades)
  // ═══════════════════════════════════════════════════════

  let maxSupply = switch (args.max_supply) { case (?m) m; case null Bal.DEFAULT_MAX_SUPPLY };
  var balState : Bal.State = Bal.newState(maxSupply);
  var allowState : Allow.State = Allow.newState();
  var blockState : BLog.State = BLog.newState();
  var certState : Cert.State = Cert.newState();

  // Token metadata (immutable after init)
  let tokenName : Text = args.name;
  let tokenSymbol : Text = args.symbol;
  let tokenDecimals : Nat8 = args.decimals;
  let tokenFee : Nat = args.fee;
  let mintingAccount : T.Account = args.minting_account;
  let maxMemoLength : Nat = switch (args.max_memo_length) { case (?m) m; case null 256 };

  // Fee collector (optional — fees go to pool if null)
  var feeCollector : ?T.Account = null;

  // ═══════════════════════════════════════════════════════
  //  ARCHIVE REGISTRY — Offload old blocks to child canisters
  //
  //  When the main StableLog exceeds archiveBlockThreshold blocks,
  //  a new Archive canister is spawned and old blocks are migrated.
  //  icrc3_get_archives returns the registry for client discovery.
  // ═══════════════════════════════════════════════════════

  type ArchiveEntry = { canisterId : Principal; firstBlock : Nat; lastBlock : Nat };
  var archives : [ArchiveEntry] = [];
  var archiveBlockThreshold : Nat = 2_000_000;  // trigger at 2M blocks (~500MB)
  var archiveBatchSize : Nat = 500;             // blocks per inter-canister call
  var archiveInProgress : Bool = false;
  var archiveNeeded : Bool = false;              // set by appendAndCertify, consumed by timer
  var localBlockOffset : Nat = 0;               // first block index still in local StableLog

  // ═══════════════════════════════════════════════════════
  //  CIRCUIT BREAKER — Cycle Drain Protection
  //
  //  Freezes ALL writes when cycle balance drops below threshold.
  //  Reads (queries) stay alive — balances, blocks, proofs all accessible.
  //  State is fully preserved. Resume automatically when topped off.
  //
  //  Cost of this check: ~200 instructions (one Cycles.balance() call).
  //  Attacker would need to drain from current balance → threshold
  //  at ~10M cycles/call = (balance - threshold) / 10M calls to trigger.
  // ═══════════════════════════════════════════════════════

  // Admin: defaults to deployer, transferable
  var adminPrincipal : Principal = initMsg.caller;

  func isAdmin(caller : Principal) : Bool {
    Principal.equal(caller, adminPrincipal);
  };

  // 100B cycles = ~30 days of idle burn. Configurable by admin.
  var circuitBreakerThreshold : Nat = 100_000_000_000;
  var circuitBreakerTripped : Bool = false;

  func guardCycles() : Bool {
    let bal = Cycles.balance();
    if (bal < circuitBreakerThreshold) {
      circuitBreakerTripped := true;
      true
    } else {
      if (circuitBreakerTripped) { circuitBreakerTripped := false };
      false
    }
  };

  // Dedup window (ICRC-1 TX_WINDOW / PERMITTED_DRIFT). The key is built by the
  // *DedupKey functions below; the Map in the DEDUP section is authoritative.
  let TX_WINDOW_NS : Nat64 = 86_400_000_000_000;
  let PERMITTED_DRIFT_NS : Nat64 = 60_000_000_000;

  // ICRC-1 deduplication: two calls are duplicates iff "all the transfer argument
  // fields and the caller have the same values". The key is therefore SHA-256 over
  // an operation tag, the caller, and EVERY field of the argument record, each
  // field self-delimiting (presence flags, length prefixes) so no two distinct
  // payloads can encode to the same byte string. Subaccounts are normalised
  // (null == 32 zero bytes) because both name the same account.
  // (Thebes Core Team, 2026-09-10: the previous key covered only caller,
  // created_at_time, amount and memo, so two payments to DIFFERENT recipients
  // with equal amount and timestamp collided and the second was refused as a
  // Duplicate of the first; a transfer and an approve could collide likewise.)
  let DEDUP_TAG_TRANSFER : Nat8 = 0x01;
  let DEDUP_TAG_APPROVE : Nat8 = 0x02;
  let DEDUP_TAG_TRANSFER_FROM : Nat8 = 0x03;
  let ZERO_SUBACCOUNT : Blob = Blob.fromArray(Array.repeat<Nat8>(0, 32));

  func dedupWriteNat64(d : Sha256.Digest, v : Nat64) {
    let n = Nat64.toNat(v);
    d.writeArray(Array.tabulate<Nat8>(8, func(i) { Nat8.fromNat((n / (256 ** (7 - i))) % 256) }));
  };

  func dedupWriteNat(d : Sha256.Digest, v : Nat) {
    // byte-count prefix then big-endian bytes; 0 encodes as one zero byte
    var tmp = v; var bc : Nat = 0;
    while (tmp > 0) { tmp /= 256; bc += 1 };
    if (bc == 0) { d.writeArray([1, 0]); return };
    d.writeArray([Nat8.fromNat(bc)]);
    d.writeArray(Array.tabulate<Nat8>(bc, func(i) { Nat8.fromNat((v / (256 ** (bc - 1 - i))) % 256) }));
  };

  func dedupWriteBlob(d : Sha256.Digest, b : Blob) {
    // 4-byte big-endian length prefix: memos are bounded by maxMemoLength, an
    // init argument, so a 2-byte prefix would not be self-delimiting for all ledgers
    let n = b.size();
    d.writeArray([Nat8.fromNat((n / 16777216) % 256), Nat8.fromNat((n / 65536) % 256), Nat8.fromNat((n / 256) % 256), Nat8.fromNat(n % 256)]);
    d.writeBlob(b);
  };

  func dedupWriteOptNat(d : Sha256.Digest, v : ?Nat) {
    switch (v) { case (?x) { d.writeArray([0x01]); dedupWriteNat(d, x) }; case null { d.writeArray([0x00]) } };
  };

  func dedupWriteOptNat64(d : Sha256.Digest, v : ?Nat64) {
    switch (v) { case (?x) { d.writeArray([0x01]); dedupWriteNat64(d, x) }; case null { d.writeArray([0x00]) } };
  };

  func dedupWriteOptBlob(d : Sha256.Digest, v : ?Blob) {
    switch (v) { case (?x) { d.writeArray([0x01]); dedupWriteBlob(d, x) }; case null { d.writeArray([0x00]) } };
  };

  func dedupWriteSubaccount(d : Sha256.Digest, s : ?Blob) {
    dedupWriteBlob(d, switch (s) { case (?b) b; case null ZERO_SUBACCOUNT });
  };

  func dedupWriteAccount(d : Sha256.Digest, a : T.Account) {
    dedupWriteBlob(d, Principal.toBlob(a.owner));
    dedupWriteSubaccount(d, a.subaccount);
  };

  func dedupDigest(tag : Nat8, caller : Principal) : Sha256.Digest {
    let d = Sha256.Digest(#sha256);
    d.writeArray([tag]);
    dedupWriteBlob(d, Principal.toBlob(caller));
    d
  };

  func transferDedupKey(caller : Principal, a : T.TransferArgs) : Blob {
    let d = dedupDigest(DEDUP_TAG_TRANSFER, caller);
    dedupWriteSubaccount(d, a.from_subaccount);
    dedupWriteAccount(d, a.to);
    dedupWriteNat(d, a.amount);
    dedupWriteOptNat(d, a.fee);
    dedupWriteOptBlob(d, a.memo);
    dedupWriteOptNat64(d, a.created_at_time);
    d.sum()
  };

  func approveDedupKey(caller : Principal, a : T.ApproveArgs) : Blob {
    let d = dedupDigest(DEDUP_TAG_APPROVE, caller);
    dedupWriteSubaccount(d, a.from_subaccount);
    dedupWriteAccount(d, a.spender);
    dedupWriteNat(d, a.amount);
    dedupWriteOptNat(d, a.expected_allowance);
    dedupWriteOptNat64(d, a.expires_at);
    dedupWriteOptNat(d, a.fee);
    dedupWriteOptBlob(d, a.memo);
    dedupWriteOptNat64(d, a.created_at_time);
    d.sum()
  };

  func transferFromDedupKey(caller : Principal, a : T.TransferFromArgs) : Blob {
    let d = dedupDigest(DEDUP_TAG_TRANSFER_FROM, caller);
    dedupWriteSubaccount(d, a.spender_subaccount);
    dedupWriteAccount(d, a.from);
    dedupWriteAccount(d, a.to);
    dedupWriteNat(d, a.amount);
    dedupWriteOptNat(d, a.fee);
    dedupWriteOptBlob(d, a.memo);
    dedupWriteOptNat64(d, a.created_at_time);
    d.sum()
  };

  // ═══════════════════════════════════════════════════════
  //  INIT — Process initial balances (first install only)
  // ═══════════════════════════════════════════════════════

  func initBalances() {
    for ((account, amount) in args.initial_balances.vals()) {
      Bal.setBalance(balState, account, amount);
      Bal.reducePool(balState, amount);
      ignore BLog.append(blockState, {
        kind = "mint"; from = null; to = ?account; spender = null;
        amount; fee = null; memo = null;
        timestamp = Nat64.fromNat(Int.abs(Time.now())); index = BLog.length(blockState);
      }, null);
    };
    switch (BLog.tipHash(blockState)) {
      case (?hash) Cert.updateTip(certState, BLog.length(blockState) - 1, hash);
      case null {};
    };
  };

  // ═══════════════════════════════════════════════════════
  //  HELPERS
  // ═══════════════════════════════════════════════════════

  func isMintingAccount(account : T.Account) : Bool {
    T.accountsEqual(account, mintingAccount)
  };

  func now() : Nat64 { Nat64.fromNat(Int.abs(Time.now())) };

  // ═══════════════════════════════════════════════════════
  //  DEDUP — check before, record after
  // ═══════════════════════════════════════════════════════
  //
  // (Thebes Core Team, 2026-09-10) Three defects fixed here:
  //  1. The key used to be REGISTERED inside the check, before the balance /
  //     allowance validation, pointing at a guessed block index. A refused call
  //     therefore poisoned its own retry for 24 h with #Duplicate naming a block
  //     that never recorded it. Now dedupCheck is read-only and commitTx records
  //     the key only after the block is appended, with the REAL block index —
  //     the same order as DFINITY's apply_transaction. There is no await between
  //     the check and the commit, so the pair runs as one atomic message.
  //  2. At the cap, entries still inside the window were evicted, so a retry
  //     inside the window could execute twice. Now only EXPIRED entries are ever
  //     pruned (a retry with their timestamp is rejected as TooOld), and at the
  //     cap new deduplicated calls are refused with TemporarilyUnavailable.
  //  3. A two-window Bloom filter on created_at_time gated the exact lookup; it
  //     rotates on wall-clock time and can drop a timestamp up to
  //     PERMITTED_DRIFT + prune slack before its retry window closes, reporting
  //     "never seen" for a real duplicate. The Map lookup is now always consulted.

  type DedupEntry = { blockIndex : Nat; timestamp : Nat64 };
  /// A deduplication record pending commit: null when the call carried no created_at_time.
  type Dedup = ?{ key : Blob; ts : Nat64 };

  var recentTxEntries = Map.empty<Blob, DedupEntry>();
  var dedupMapSize : Nat = 0;
  /// Live (in-window) entries held at most. At the cap new deduplicated calls are
  /// refused; nothing inside the window is ever evicted.
  let DEDUP_MAP_CAP : Nat = 500_000;

  // Expired-only pruning. An entry is expired once no retry could still carry
  // its timestamp: ts + TX_WINDOW + PERMITTED_DRIFT < now (plus 60 s slack).
  var dedupPruneCounter : Nat = 0;
  func pruneDedupMap() {
    dedupPruneCounter += 1;
    let atCap = dedupMapSize >= DEDUP_MAP_CAP;
    if (not atCap and dedupPruneCounter % 5 != 0) return;
    let n = now();
    let horizon = TX_WINDOW_NS + PERMITTED_DRIFT_NS + 60_000_000_000;
    if (n < horizon) return;
    let cutoff = n - horizon;
    let batchSize = if (atCap) 2000 else Nat.min(500, Nat.max(20, dedupMapSize / 100));
    let toDelete = List.empty<Blob>();
    label scan for ((key, entry) in Map.entries(recentTxEntries)) {
      if (List.size(toDelete) >= batchSize) break scan;
      if (entry.timestamp < cutoff) List.add(toDelete, key);
    };
    for (key in List.values(toDelete)) {
      if (Map.delete(recentTxEntries, Blob.compare, key)) dedupMapSize -= 1;
    };
  };

  /// Read-only: validates the time window and looks the key up. Writes nothing
  /// to the dedup state (pruning removes only expired entries).
  func dedupCheck(created_at_time : ?Nat64, mkKey : () -> Blob) : { #ok : Dedup; #TooOld; #InFuture : Nat64; #Duplicate : Nat; #Full } {
    pruneDedupMap();
    switch (created_at_time) {
      case null #ok(null);
      case (?ts) {
        let n = now();
        if (ts + TX_WINDOW_NS + PERMITTED_DRIFT_NS < n) return #TooOld;
        if (ts > n + PERMITTED_DRIFT_NS) return #InFuture(n);
        let key = mkKey();
        switch (Map.get(recentTxEntries, Blob.compare, key)) {
          case (?entry) return #Duplicate(entry.blockIndex);
          case null {};
        };
        if (dedupMapSize >= DEDUP_MAP_CAP) return #Full;
        #ok(?{ key; ts })
      };
    };
  };

  /// Append the block, then record its dedup key against the block's real index.
  func commitTx(tx : T.Transaction, effectiveFee : ?Nat, dedup : Dedup) : Nat {
    let idx = appendAndCertify(tx, effectiveFee);
    switch (dedup) {
      case (?d) {
        Map.add(recentTxEntries, Blob.compare, d.key, { blockIndex = idx; timestamp = d.ts });
        dedupMapSize += 1;
      };
      case null {};
    };
    idx
  };

  func validateMemo(memo : ?Blob) : ?Text {
    switch (memo) {
      case (?m) { if (m.size() > maxMemoLength) ?("Memo too long: " # Nat.toText(m.size()) # " > " # Nat.toText(maxMemoLength)) else null };
      case null null;
    };
  };

  func validateSubaccount(sub : ?Blob) : ?Text {
    switch (sub) {
      case (?s) { if (s.size() != 32) ?("Subaccount must be 32 bytes, got " # Nat.toText(s.size())) else null };
      case null null;
    };
  };

  func makeTx(kind : Text, from : ?T.Account, to : ?T.Account, spender : ?T.Account, amount : Nat, fee : ?Nat, memo : ?Blob) : T.Transaction {
    { kind; from; to; spender; amount; fee; memo; timestamp = now(); index = BLog.length(blockState) }
  };

  /// Append block + update certified data atomically.
  /// Checks archive threshold and schedules auto-archive if exceeded.
  func appendAndCertify(tx : T.Transaction, effectiveFee : ?Nat) : Nat {
    let idx = BLog.append(blockState, tx, effectiveFee);
    switch (BLog.tipHash(blockState)) {
      case (?hash) Cert.updateTip(certState, idx, hash);
      case null {};
    };
    // Auto-archive flag: checked by the maintenance timer
    let localCount = BLog.length(blockState) - localBlockOffset;
    if (localCount > archiveBlockThreshold and not archiveInProgress) {
      archiveNeeded := true;
    };
    idx
  };

  // ═══════════════════════════════════════════════════════
  //  ICRC-1: TRANSFER
  // ═══════════════════════════════════════════════════════

  public shared ({ caller }) func icrc1_transfer(transferArgs : T.TransferArgs) : async { #Ok : Nat; #Err : T.TransferError } {
    if (guardCycles()) return #Err(#TemporarilyUnavailable);
    switch (validateSubaccount(transferArgs.from_subaccount)) {
      case (?e) return #Err(#GenericError({ error_code = 100; message = e })); case null {};
    };
    switch (validateSubaccount(transferArgs.to.subaccount)) {
      case (?e) return #Err(#GenericError({ error_code = 100; message = e })); case null {};
    };

    let from : T.Account = { owner = caller; subaccount = transferArgs.from_subaccount };
    let to = transferArgs.to;
    let amount = transferArgs.amount;

    // Minting account: fee must be 0. Burns (to minting): fee must be 0. Regular: fee must be tokenFee.
    let isMint = isMintingAccount(from);
    let isBurn = isMintingAccount(to);
    let expectedFee : Nat = if (isMint or isBurn) 0 else tokenFee;
    let fee = switch (transferArgs.fee) {
      case (?f) { if (f != expectedFee) return #Err(#BadFee({ expected_fee = expectedFee })); f };
      case null expectedFee;
    };

    switch (validateMemo(transferArgs.memo)) {
      case (?e) return #Err(#GenericError({ error_code = 101; message = e })); case null {};
    };

    let dedup : Dedup = switch (dedupCheck(transferArgs.created_at_time, func() : Blob { transferDedupKey(caller, transferArgs) })) {
      case (#TooOld) return #Err(#TooOld);
      case (#InFuture(t)) return #Err(#CreatedInFuture({ ledger_time = t }));
      case (#Duplicate(idx)) return #Err(#Duplicate({ duplicate_of = idx }));
      case (#Full) return #Err(#TemporarilyUnavailable);
      case (#ok(d)) d;
    };

    // Burn — enforce min_burn_amount
    if (isMintingAccount(to)) {
      if (amount == 0) return #Err(#BadBurn({ min_burn_amount = 1 }));
      switch (Bal.burn(balState, from, amount + fee)) {
        case (#err(#InsufficientFunds({ balance }))) return #Err(#InsufficientFunds({ balance }));
        case (#ok(())) {};
      };
      let tx = makeTx("burn", ?from, null, null, amount, ?fee, transferArgs.memo);
      let idx = commitTx(tx, ?fee, dedup);
      return #Ok(idx);
    };

    // Mint
    if (isMintingAccount(from)) {
      switch (Bal.mint(balState, to, amount)) {
        case (#err(_)) return #Err(#GenericError({ error_code = 1; message = "Mint exceeds supply" }));
        case (#ok(())) {};
      };
      let tx = makeTx("mint", null, ?to, null, amount, null, transferArgs.memo);
      let idx = commitTx(tx, null, dedup);
      return #Ok(idx);
    };

    // Regular transfer
    switch (Bal.transfer(balState, from, to, amount, fee, feeCollector)) {
      case (#err(#InsufficientFunds({ balance }))) return #Err(#InsufficientFunds({ balance }));
      case (#ok(())) {};
    };
    let tx = makeTx("transfer", ?from, ?to, null, amount, ?fee, transferArgs.memo);
    let idx = commitTx(tx, ?fee, dedup);
    #Ok(idx)
  };

  // ═══════════════════════════════════════════════════════
  //  ICRC-2: APPROVE
  // ═══════════════════════════════════════════════════════

  public shared ({ caller }) func icrc2_approve(approveArgs : T.ApproveArgs) : async { #Ok : Nat; #Err : T.ApproveError } {
    if (guardCycles()) return #Err(#TemporarilyUnavailable);
    switch (validateSubaccount(approveArgs.from_subaccount)) {
      case (?e) return #Err(#GenericError({ error_code = 100; message = e })); case null {};
    };
    switch (validateSubaccount(approveArgs.spender.subaccount)) {
      case (?e) return #Err(#GenericError({ error_code = 100; message = e })); case null {};
    };

    let from : T.Account = { owner = caller; subaccount = approveArgs.from_subaccount };
    let spender = approveArgs.spender;

    // Minting account cannot approve (would delegate mint authority)
    if (isMintingAccount(from)) {
      return #Err(#GenericError({ error_code = 1; message = "the minting account cannot delegate mints" }));
    };

    // Cannot approve to self
    if (T.accountsEqual(from, spender)) {
      return #Err(#GenericError({ error_code = 2; message = "self-approval not allowed" }));
    };

    let fee = switch (approveArgs.fee) {
      case (?f) { if (f != tokenFee) return #Err(#BadFee({ expected_fee = tokenFee })); f };
      case null tokenFee;
    };

    switch (validateMemo(approveArgs.memo)) {
      case (?e) return #Err(#GenericError({ error_code = 101; message = e })); case null {};
    };

    let dedup : Dedup = switch (dedupCheck(approveArgs.created_at_time, func() : Blob { approveDedupKey(caller, approveArgs) })) {
      case (#TooOld) return #Err(#TooOld);
      case (#InFuture(t)) return #Err(#CreatedInFuture({ ledger_time = t }));
      case (#Duplicate(idx)) return #Err(#Duplicate({ duplicate_of = idx }));
      case (#Full) return #Err(#TemporarilyUnavailable);
      case (#ok(d)) d;
    };

    // Deduct fee FIRST (atomic: if approve fails, restore fee)
    switch (Bal.debit(balState, from, fee)) {
      case (#err(_)) return #Err(#InsufficientFunds({ balance = Bal.getBalance(balState, from) }));
      case (#ok(_)) {};
    };

    // Set allowance (restore fee on failure)
    switch (Allow.approve(allowState, from, spender, approveArgs.amount, approveArgs.expires_at, approveArgs.expected_allowance)) {
      case (#err(#AllowanceChanged(a))) {
        Bal.credit(balState, from, fee);
        return #Err(#AllowanceChanged(a));
      };
      case (#err(#Expired(e))) {
        Bal.credit(balState, from, fee);
        return #Err(#Expired(e));
      };
      case (#err(#InsufficientFunds(f))) {
        Bal.credit(balState, from, fee);
        return #Err(#InsufficientFunds(f));
      };
      case (#ok(())) {};
    };

    // The approve fee leaves the holder's balance; account for it the way
    // transfer fees are accounted for (collector, else the pool), so that
    // icrc1_total_supply keeps equalling the sum of balances.
    // (Thebes Core Team, 2026-09-09: previously the fee was debited and
    // neither credited nor returned, overstating supply by one fee per approve.)
    switch (feeCollector) {
      case (?fc) { Bal.credit(balState, fc, fee) };
      case null { balState.tokenPool += fee };
    };

    let tx = makeTx("approve", ?from, null, ?spender, approveArgs.amount, ?fee, approveArgs.memo);
    let idx = commitTx(tx, ?fee, dedup);
    #Ok(idx)
  };

  // ═══════════════════════════════════════════════════════
  //  ICRC-2: TRANSFER_FROM
  // ═══════════════════════════════════════════════════════

  public shared ({ caller }) func icrc2_transfer_from(tfArgs : T.TransferFromArgs) : async { #Ok : Nat; #Err : T.TransferFromError } {
    if (guardCycles()) return #Err(#TemporarilyUnavailable);
    switch (validateSubaccount(tfArgs.spender_subaccount)) {
      case (?e) return #Err(#GenericError({ error_code = 100; message = e })); case null {};
    };
    switch (validateSubaccount(tfArgs.from.subaccount)) {
      case (?e) return #Err(#GenericError({ error_code = 100; message = e })); case null {};
    };
    switch (validateSubaccount(tfArgs.to.subaccount)) {
      case (?e) return #Err(#GenericError({ error_code = 100; message = e })); case null {};
    };

    let spender : T.Account = { owner = caller; subaccount = tfArgs.spender_subaccount };
    let from = tfArgs.from;
    let to = tfArgs.to;
    let amount = tfArgs.amount;

    // Burns and mints have fee = 0; regular transfers use tokenFee
    let isBurnTf = isMintingAccount(to);
    let isMintTf = isMintingAccount(from);
    let expectedFeeTf : Nat = if (isBurnTf or isMintTf) 0 else tokenFee;
    let fee = switch (tfArgs.fee) {
      case (?f) { if (f != expectedFeeTf) return #Err(#BadFee({ expected_fee = expectedFeeTf })); f };
      case null expectedFeeTf;
    };

    switch (validateMemo(tfArgs.memo)) {
      case (?e) return #Err(#GenericError({ error_code = 101; message = e })); case null {};
    };

    let dedup : Dedup = switch (dedupCheck(tfArgs.created_at_time, func() : Blob { transferFromDedupKey(caller, tfArgs) })) {
      case (#TooOld) return #Err(#TooOld);
      case (#InFuture(t)) return #Err(#CreatedInFuture({ ledger_time = t }));
      case (#Duplicate(idx)) return #Err(#Duplicate({ duplicate_of = idx }));
      case (#Full) return #Err(#TemporarilyUnavailable);
      case (#ok(d)) d;
    };

    // Check + use allowance (skip if self-transfer)
    let needsAllowance = not T.accountsEqual(from, spender);
    // Save allowance BEFORE decrement so we can restore exactly on failure
    let savedAllowance = if (needsAllowance) {
      ?Allow.getAllowance(allowState, from, spender)
    } else { null };

    if (needsAllowance) {
      switch (Allow.useAllowance(allowState, from, spender, amount + fee)) {
        case (#err(#InsufficientAllowance(a))) return #Err(#InsufficientAllowance(a));
        case (#ok(())) {};
      };
    };

    // Handle burn (to == minting), mint (from == minting), or regular transfer
    let isBurn = isMintingAccount(to);
    let isMint = isMintingAccount(from);

    if (isBurn) {
      // BadBurn check: amount must be > 0 (same as icrc1_transfer burn path)
      if (amount == 0) {
        switch (savedAllowance) {
          case (?saved) { ignore Allow.approve(allowState, from, spender, saved.allowance, saved.expires_at, null) };
          case null {};
        };
        return #Err(#GenericError({ error_code = 3; message = "BadBurn: min_burn_amount is 1" }));
      };
      switch (Bal.burn(balState, from, amount)) {
        case (#err(#InsufficientFunds({ balance }))) {
          switch (savedAllowance) {
            case (?saved) { ignore Allow.approve(allowState, from, spender, saved.allowance, saved.expires_at, null) };
            case null {};
          };
          return #Err(#InsufficientFunds({ balance }));
        };
        case (#ok(())) {};
      };
      let tx = makeTx("burn", ?from, null, ?spender, amount, null, tfArgs.memo);
      let idx = commitTx(tx, null, dedup);
      return #Ok(idx);
    };

    if (isMint) {
      switch (Bal.mint(balState, to, amount)) {
        case (#err(_)) {
          // Restore allowance on mint failure (same pattern as burn + transfer paths)
          switch (savedAllowance) {
            case (?saved) { ignore Allow.approve(allowState, from, spender, saved.allowance, saved.expires_at, null) };
            case null {};
          };
          return #Err(#GenericError({ error_code = 1; message = "Mint exceeds supply" }));
        };
        case (#ok(())) {};
      };
      let tx = makeTx("mint", null, ?to, ?spender, amount, null, tfArgs.memo);
      let idx = commitTx(tx, null, dedup);
      return #Ok(idx);
    };

    // Regular transfer
    switch (Bal.transfer(balState, from, to, amount, fee, feeCollector)) {
      case (#err(#InsufficientFunds({ balance }))) {
        switch (savedAllowance) {
          case (?saved) { ignore Allow.approve(allowState, from, spender, saved.allowance, saved.expires_at, null) };
          case null {};
        };
        return #Err(#InsufficientFunds({ balance }));
      };
      case (#ok(())) {};
    };

    let tx = makeTx("transfer", ?from, ?to, ?spender, amount, ?fee, tfArgs.memo);
    let idx = commitTx(tx, ?fee, dedup);
    #Ok(idx)
  };

  // ═══════════════════════════════════════════════════════
  //  ICRC-1 QUERIES
  // ═══════════════════════════════════════════════════════

  public query func icrc1_name() : async Text { tokenName };
  public query func icrc1_symbol() : async Text { tokenSymbol };
  public query func icrc1_decimals() : async Nat8 { tokenDecimals };
  public query func icrc1_fee() : async Nat { tokenFee };
  public query func icrc1_total_supply() : async Nat { Bal.totalSupply(balState) };
  public query func icrc1_minting_account() : async ?T.Account { ?mintingAccount };

  public query func icrc1_balance_of(account : T.Account) : async Nat {
    Bal.getBalance(balState, account)
  };

  public query func icrc1_metadata() : async [(Text, T.Value)] {
    [
      ("icrc1:name", #Text(tokenName)),
      ("icrc1:symbol", #Text(tokenSymbol)),
      ("icrc1:decimals", #Nat(Nat8.toNat(tokenDecimals))),
      ("icrc1:fee", #Nat(tokenFee)),
      ("icrc1:max_memo_length", #Nat(maxMemoLength)),
    ]
  };

  public query func icrc1_supported_standards() : async [{ name : Text; url : Text }] {
    [
      { name = "ICRC-1"; url = "https://github.com/dfinity/ICRC-1/tree/main/standards/ICRC-1" },
      { name = "ICRC-2"; url = "https://github.com/dfinity/ICRC-1/tree/main/standards/ICRC-2" },
      { name = "ICRC-3"; url = "https://github.com/dfinity/ICRC-1/tree/main/standards/ICRC-3" },
      { name = "ICRC-10"; url = "https://github.com/dfinity/ICRC/tree/main/ICRCs/ICRC-10" },
    ]
  };

  // ═══════════════════════════════════════════════════════
  //  CIRCUIT BREAKER STATUS
  // ═══════════════════════════════════════════════════════

  public query func getShieldStatus() : async {
    cycleBalance : Nat;
    threshold : Nat;
    tripped : Bool;
    blockCount : Nat;
  } {
    {
      cycleBalance = Cycles.balance();
      threshold = circuitBreakerThreshold;
      tripped = circuitBreakerTripped;
      blockCount = BLog.length(blockState);
    }
  };

  public shared ({ caller }) func setCircuitBreakerThreshold(newThreshold : Nat) : async () {
    assert(isAdmin(caller));
    circuitBreakerThreshold := newThreshold;
  };

  /// Transfer admin to a new principal. Only current admin can call.
  public shared ({ caller }) func transferAdmin(newAdmin : Principal) : async () {
    assert(isAdmin(caller));
    assert(not Principal.isAnonymous(newAdmin));
    adminPrincipal := newAdmin;
  };

  public query func getAdmin() : async Principal { adminPrincipal };

  /// ICRC-3: Supported block types
  public query func icrc3_supported_block_types() : async [{ block_type : Text; url : Text }] {
    [
      { block_type = "1xfer"; url = "https://github.com/dfinity/ICRC-1/tree/main/standards/ICRC-3" },
      { block_type = "2xfer"; url = "https://github.com/dfinity/ICRC-1/tree/main/standards/ICRC-3" },
      { block_type = "1burn"; url = "https://github.com/dfinity/ICRC-1/tree/main/standards/ICRC-3" },
      { block_type = "1mint"; url = "https://github.com/dfinity/ICRC-1/tree/main/standards/ICRC-3" },
      { block_type = "2approve"; url = "https://github.com/dfinity/ICRC-1/tree/main/standards/ICRC-3" },
    ]
  };

  // ═══════════════════════════════════════════════════════
  //  ICRC-2 QUERIES
  // ═══════════════════════════════════════════════════════

  public query func icrc2_allowance(allowanceArgs : T.AllowanceArgs) : async T.Allowance {
    Allow.getAllowance(allowState, allowanceArgs.account, allowanceArgs.spender)
  };

  // ═══════════════════════════════════════════════════════
  //  INDEX QUERIES (index-ng compatible — THE INNOVATION)
  // ═══════════════════════════════════════════════════════

  public query func get_account_transactions(args : T.GetAccountTransactionsArgs) : async T.GetAccountTransactionsResult {
    let txs = BLog.getAccountTransactions(blockState, args.account, args.start, args.max_results);
    let balance = Bal.getBalance(balState, args.account);
    let oldest = BLog.getOldestTxId(blockState, args.account);
    { transactions = txs; oldest_tx_id = oldest; balance }
  };

  public query func list_subaccounts(owner : Principal, start : ?Blob) : async [Blob] {
    BLog.listSubaccounts(blockState, owner, start)
  };

  // ═══════════════════════════════════════════════════════
  //  ICRC-3: BLOCK LOG
  // ═══════════════════════════════════════════════════════

  public query func icrc3_get_blocks(args : [T.GetBlocksArgs]) : async { blocks : [T.Block]; log_length : Nat } {
    let allBlocks = List.empty<T.Block>();
    for (range in args.vals()) {
      // Clamp range to locally-held blocks (archived blocks are in archive canisters)
      let effectiveStart = Nat.max(range.start, localBlockOffset);
      if (effectiveStart < BLog.length(blockState)) {
        let localIdx = effectiveStart - localBlockOffset;
        let effectiveLen = Nat.min(range.length, BLog.length(blockState) - effectiveStart);
        let rawBlocks = BLog.getBlocks(blockState, localIdx, effectiveLen);
        for (b in rawBlocks.vals()) {
          // Restore absolute block index for the client
          List.add(allBlocks, { id = localBlockOffset + b.index; block = blockToValue(b) });
        };
      };
    };
    { blocks = List.toArray(allBlocks); log_length = BLog.length(blockState) }
  };

  /// Encode block as ICRC-3 Value (List-based O(1) field building)
  func blockToValue(b : BLog.Block) : T.Value {
    let btype = switch (b.transaction.kind) {
      case "transfer" {
        switch (b.transaction.spender) {
          case (?_) "2xfer";
          case null "1xfer";
        };
      };
      case "burn" "1burn";
      case "mint" "1mint";
      case "approve" "2approve";
      case (other) other;
    };

    let txFields = List.empty<(Text, T.Value)>();
    List.add(txFields, ("idx", #Nat(b.index)));
    List.add(txFields, ("amt", #Nat(b.transaction.amount)));
    switch (b.transaction.from) {
      case (?a) { List.add(txFields, ("from", accountToValue(a))) };
      case null {};
    };
    switch (b.transaction.to) {
      case (?a) { List.add(txFields, ("to", accountToValue(a))) };
      case null {};
    };
    switch (b.transaction.spender) {
      case (?a) { List.add(txFields, ("spender", accountToValue(a))) };
      case null {};
    };
    switch (b.transaction.memo) {
      case (?m) { List.add(txFields, ("memo", #Blob(m))) };
      case null {};
    };

    let fields = List.empty<(Text, T.Value)>();
    List.add(fields, ("btype", #Text(btype)));
    List.add(fields, ("ts", #Nat(Nat64.toNat(b.timestamp))));
    List.add(fields, ("tx", #Map(List.toArray(txFields))));
    switch (b.effectiveFee) {
      case (?f) { List.add(fields, ("fee", #Nat(f))) };
      case null {};
    };
    switch (b.parentHash) {
      case (?h) { List.add(fields, ("phash", #Blob(h))) };
      case null {};
    };
    #Map(List.toArray(fields))
  };

  func accountToValue(a : T.Account) : T.Value {
    switch (a.subaccount) {
      case (?s) #Map([("owner", #Blob(Principal.toBlob(a.owner))), ("subaccount", #Blob(s))]);
      case null #Map([("owner", #Blob(Principal.toBlob(a.owner)))]);
    };
  };

  // ═══════════════════════════════════════════════════════
  //  ICRC-3: GET TRANSACTIONS (required by spec)
  // ═══════════════════════════════════════════════════════

  type ArchiveQueryInterface = actor {
    icrc3_get_blocks : shared query [{ start : Nat; length : Nat }] -> async {
      blocks : [T.Block];
      log_length : Nat;
    };
  };

  public query func icrc3_get_transactions(args : { start : Nat; length : Nat }) : async {
    transactions : [T.Block];
    log_length : Nat;
    archived_transactions : [{
      args : [{ start : Nat; length : Nat }];
      callback : shared query [{ start : Nat; length : Nat }] -> async {
        blocks : [T.Block];
        log_length : Nat;
      };
    }];
  } {
    let requestedEnd = args.start + args.length;
    let totalLogLen = localBlockOffset + BLog.length(blockState);

    // Build archive callbacks for any requested blocks that fall in archived ranges
    type ArchiveCallback = {
      args : [{ start : Nat; length : Nat }];
      callback : shared query [{ start : Nat; length : Nat }] -> async {
        blocks : [T.Block];
        log_length : Nat;
      };
    };

    // Count matching archives first, then build array
    var matchCount : Nat = 0;
    for (a in archives.vals()) {
      if (args.start <= a.lastBlock and requestedEnd > a.firstBlock) {
        matchCount += 1;
      };
    };

    let archivedEntries = Array.tabulate<ArchiveCallback>(matchCount, func(idx : Nat) : ArchiveCallback {
      // Find the idx-th matching archive
      var matched : Nat = 0;
      var result : ArchiveCallback = {
        args = []; callback = (actor("aaaaa-aa") : ArchiveQueryInterface).icrc3_get_blocks;
      };
      label scan for (a in archives.vals()) {
        if (args.start <= a.lastBlock and requestedEnd > a.firstBlock) {
          if (matched == idx) {
            let overlapStart = Nat.max(args.start, a.firstBlock);
            let overlapEnd = Nat.min(requestedEnd, a.lastBlock + 1);
            let archiveActor : ArchiveQueryInterface = actor (Principal.toText(a.canisterId));
            result := {
              args = [{ start = overlapStart; length = overlapEnd - overlapStart }];
              callback = archiveActor.icrc3_get_blocks;
            };
            break scan;
          };
          matched += 1;
        };
      };
      result;
    });

    // Serve locally-held blocks
    let effectiveStart = Nat.max(args.start, localBlockOffset);
    let blocks = if (effectiveStart < totalLogLen) {
      let localIdx = effectiveStart - localBlockOffset;
      let effectiveLen = Nat.min(args.length, totalLogLen - effectiveStart);
      let rawBlocks = BLog.getBlocks(blockState, localIdx, effectiveLen);
      Array.map<BLog.Block, T.Block>(rawBlocks, func(b) {
        { id = localBlockOffset + b.index; block = blockToValue(b) }
      })
    } else { [] };

    {
      transactions = blocks;
      log_length = totalLogLen;
      archived_transactions = archivedEntries;
    }
  };

  // ═══════════════════════════════════════════════════════
  //  ICRC-10: SUPPORTED STANDARDS
  // ═══════════════════════════════════════════════════════

  public query func icrc10_supported_standards() : async [{ name : Text; url : Text }] {
    [
      { name = "ICRC-1"; url = "https://github.com/dfinity/ICRC-1/tree/main/standards/ICRC-1" },
      { name = "ICRC-2"; url = "https://github.com/dfinity/ICRC-1/tree/main/standards/ICRC-2" },
      { name = "ICRC-3"; url = "https://github.com/dfinity/ICRC-1/tree/main/standards/ICRC-3" },
      { name = "ICRC-10"; url = "https://github.com/dfinity/ICRC/tree/main/ICRCs/ICRC-10" },
    ]
  };

  // ═══════════════════════════════════════════════════════
  //  ICRC-3: ARCHIVES
  // ═══════════════════════════════════════════════════════

  public query func icrc3_get_archives(args : { from : ?Principal }) : async [{
    canister_id : Principal;
    start : Nat;
    end : Nat;
  }] {
    // Return all archive canisters, optionally filtered by `from` principal
    let startFrom : Nat = switch (args.from) {
      case null 0;
      case (?p) {
        var skip : Nat = 0;
        label find for (a in archives.vals()) {
          if (Principal.equal(a.canisterId, p)) break find;
          skip += 1;
        };
        skip
      };
    };
    Array.tabulate<{ canister_id : Principal; start : Nat; end : Nat }>(
      if (startFrom >= archives.size()) 0 else archives.size() - startFrom,
      func(i) {
        let a = archives[startFrom + i];
        { canister_id = a.canisterId; start = a.firstBlock; end = a.lastBlock }
      }
    )
  };

  // ═══════════════════════════════════════════════════════
  //  ICRC-3: TIP CERTIFICATE (certified data)
  // ═══════════════════════════════════════════════════════

  public query func icrc3_get_tip_certificate() : async ?{
    certificate : Blob;
    hash_tree : Blob;
  } {
    Cert.getTipCertificate(certState)
  };

  // ═══════════════════════════════════════════════════════
  //  MERKLE MOUNTAIN RANGE — O(log n) inclusion proofs
  // ═══════════════════════════════════════════════════════

  /// Get the MMR root hash (commitment over all blocks)
  public query func mmr_root() : async ?Blob {
    BLog.mmrRoot(blockState)
  };

  /// Generate an inclusion proof for a specific block
  public query func mmr_proof(blockIndex : Nat) : async ?{
    siblings : [Blob];
    peakIndex : Nat;
    peaks : [Blob];
  } {
    BLog.mmrProof(blockState, blockIndex)
  };

  // ═══════════════════════════════════════════════════════
  //  STATUS + ADMIN
  // ═══════════════════════════════════════════════════════

  public query func status() : async {
    total_transactions : Nat;
    total_accounts : Nat;
    total_supply : Nat;
    total_allowances : Nat;
    index_synced : Bool;
    mmr_peaks : Nat;
  } {
    {
      total_transactions = BLog.length(blockState);
      total_accounts = Bal.numAccounts(balState);
      total_supply = Bal.totalSupply(balState);
      total_allowances = Allow.size(allowState);
      index_synced = true;
      mmr_peaks = BLog.mmrPeakCount(blockState);
    }
  };

  public shared ({ caller }) func set_fee_collector(fc : ?T.Account) : async () {
    assert(isAdmin(caller));
    feeCollector := fc;
  };

  // ═══════════════════════════════════════════════════════
  //  ARCHIVE MANAGEMENT
  // ═══════════════════════════════════════════════════════

  /// Set archive threshold (admin only). Blocks in the main canister's StableLog
  /// beyond this count trigger automatic archival.
  public shared ({ caller }) func setArchiveThreshold(threshold : Nat) : async () {
    assert(isAdmin(caller));
    archiveBlockThreshold := threshold;
  };

  /// Manually trigger archive spawning (admin only).
  /// Spawns a new Archive canister, migrates blocks [localBlockOffset..currentCount-retainCount],
  /// then updates the archive registry.
  public shared ({ caller }) func triggerArchive(retainCount : Nat, archiveCycles : Nat) : async { #ok : Principal; #err : Text } {
    assert(isAdmin(caller));
    if (archiveInProgress) return #err("Archive already in progress");
    let totalBlocks = BLog.length(blockState);
    if (totalBlocks <= retainCount) return #err("Nothing to archive");

    archiveInProgress := true;

    try {
      // Spawn new Archive canister
      let archive = await (with cycles = archiveCycles) Archive.Archive(Principal.fromActor(self));
      let archiveId = Principal.fromActor(archive);

      let migrateStart = localBlockOffset;
      let migrateEnd = totalBlocks - retainCount;

      await archive.init(migrateStart);

      // Migrate blocks in batches
      var pos = migrateStart;
      while (pos < migrateEnd) {
        let batchEnd = Nat.min(pos + archiveBatchSize, migrateEnd);
        let batch = BLog.getRawBlobs(blockState, pos - localBlockOffset, batchEnd - pos);
        ignore await archive.appendBlocks(batch);
        pos := batchEnd;
      };

      // Update registry
      let entry : ArchiveEntry = { canisterId = archiveId; firstBlock = migrateStart; lastBlock = migrateEnd - 1 };
      let newArchives = Array.tabulate<ArchiveEntry>(archives.size() + 1, func(i) {
        if (i < archives.size()) archives[i] else entry
      });
      archives := newArchives;
      localBlockOffset := migrateEnd;
      archiveInProgress := false;

      #ok(archiveId)
    } catch (e) {
      archiveInProgress := false;
      #err("Archive failed: " # Error.message(e))
    }
  };

  /// Query archive status
  public query func getArchiveStatus() : async {
    archiveCount : Nat;
    localBlockOffset : Nat;
    localBlockCount : Nat;
    totalBlocks : Nat;
    archiveThreshold : Nat;
  } {
    {
      archiveCount = archives.size();
      localBlockOffset;
      localBlockCount = BLog.length(blockState) - localBlockOffset;
      totalBlocks = BLog.length(blockState);
      archiveThreshold = archiveBlockThreshold;
    }
  };

  // Init at end to avoid forward references.
  // Only run on first install — state persists across upgrades.
  if (BLog.length(blockState) == 0) {
    initBalances();
  };

  // IC resets CertifiedData on upgrade — recertify from persisted state
  switch (BLog.tipHash(blockState)) {
    case (?hash) Cert.updateTip(certState, BLog.length(blockState) - 1, hash);
    case null {};
  };

  // ═══════════════════════════════════════════════════════
  //  MAINTENANCE TIMER — prune expired allowances every 60s
  // ═══════════════════════════════════════════════════════

  ignore Timer.recurringTimer<system>(#seconds 60, func() : async () {
    ignore Allow.prune(allowState, 50);
    // Auto-archive: trigger when block count exceeds threshold
    if (archiveNeeded and not archiveInProgress) {
      archiveNeeded := false;
      try { ignore await triggerArchive(archiveBlockThreshold / 2, 1_000_000_000_000) }
      catch (_) { archiveInProgress := false }; // prevent permanent deadlock on failure
    };
  });
};
