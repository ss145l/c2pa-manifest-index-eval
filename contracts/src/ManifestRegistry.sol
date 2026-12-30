// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ManifestRegistry (proposed design with key recovery)
/// @notice ManifestCommit plus what is needed when the registration key is stolen or lost.
///
///   Identifier : id = bytes12(keccak256(abi.encode(owner, salt))) -- 96 bits, small enough for a
///                watermark payload; forging one for another owner takes about 2^96 hashes.
///                Off-chain convention: salt = keccak256(signerFingerprint, nonce), so the identifier
///                also commits to the C2PA signer of the manifest (checked by readers, not here).
///   Waiting    : with delay W > 0, a change proposed by the controller takes effect only after W.
///   Recovery   : 2 of 3 guardians (fixed at registration) can replace the controller and set the
///                commitment directly.
///   Pending    : batchInvalidate = true  -> recovery voids every pending change of the old key at once
///                batchInvalidate = false -> each pending change must be rejected by 2 guardians
/// @dev Storage: the commitment is the first slot of the record, so a light client still needs one
///      storage proof: keccak256(bytes32(id) . 0).
contract ManifestRegistry {
    struct Rec {
        bytes32 commit;          // slot +0
        address controller;      // slot +1
        uint64 epoch;            // slot +1
        uint64 delay;            // slot +2
        uint64 nextPid;          // slot +2
        uint64 recoveries;       // slot +2
        bool batchInvalidate;    // slot +2
        bytes32 guardiansHash;   // slot +3
    }

    struct Pending {
        bytes32 commit;
        uint64 eta;
        uint64 epoch;
        uint8 state; // 1 open, 2 executed, 3 rejected
    }

    uint8 private constant OPEN = 1;
    uint8 private constant EXECUTED = 2;
    uint8 private constant REJECTED = 3;

    mapping(bytes12 => Rec) private _recs;
    mapping(bytes12 => mapping(uint256 => Pending)) private _pending;
    mapping(bytes32 => uint256) private _approvals; // action => bitmask of guardians who approved

    event Registered(bytes12 indexed id, address controller, bytes32 commit, bytes body);
    event Proposed(bytes12 indexed id, uint256 pid, bytes32 commit, uint64 eta, bytes body);
    event Executed(bytes12 indexed id, uint256 pid, bytes32 commit);
    event Rejected(bytes12 indexed id, uint256 pid);
    event Recovered(bytes12 indexed id, address controller, bytes32 commit, uint64 epoch, bytes body);

    error AlreadyRegistered(bytes12 id);
    error NotController(bytes12 id);
    error NotOpen(bytes12 id, uint256 pid);
    error TooEarly(bytes12 id, uint256 pid);
    error Invalidated(bytes12 id, uint256 pid);
    error BadGuardians(bytes12 id);
    error NotGuardian(bytes12 id);

    uint256 public constant IMMEDIATE = type(uint256).max;

    function idOf(address owner, bytes32 salt) public pure returns (bytes12) {
        return bytes12(keccak256(abi.encode(owner, salt)));
    }

    function register(bytes32 salt, bytes calldata body, address[3] calldata guardians, uint64 delay, bool batchInvalidate)
        external
        returns (bytes12 id)
    {
        id = idOf(msg.sender, salt);
        Rec storage r = _recs[id];
        if (r.controller != address(0)) revert AlreadyRegistered(id);
        r.commit = keccak256(body);
        r.controller = msg.sender;
        r.delay = delay;
        r.batchInvalidate = batchInvalidate;
        r.guardiansHash = keccak256(abi.encode(guardians));
        emit Registered(id, msg.sender, r.commit, body);
    }

    /// @notice The controller proposes a new body. Immediate when delay == 0 (returns IMMEDIATE).
    function propose(bytes12 id, bytes calldata body) external returns (uint256 pid) {
        Rec storage r = _recs[id];
        if (msg.sender != r.controller) revert NotController(id);
        bytes32 c = keccak256(body);
        if (r.delay == 0) {
            r.commit = c;
            emit Proposed(id, IMMEDIATE, c, uint64(block.timestamp), body);
            emit Executed(id, IMMEDIATE, c);
            return IMMEDIATE;
        }
        pid = r.nextPid++;
        uint64 eta = uint64(block.timestamp) + r.delay;
        _pending[id][pid] = Pending(c, eta, r.epoch, OPEN);
        emit Proposed(id, pid, c, eta, body);
    }

    /// @notice Anyone may apply a pending change once its waiting period has passed.
    function execute(bytes12 id, uint256 pid) external {
        Rec storage r = _recs[id];
        Pending storage p = _pending[id][pid];
        if (p.state != OPEN) revert NotOpen(id, pid);
        if (block.timestamp < p.eta) revert TooEarly(id, pid);
        if (r.batchInvalidate && p.epoch != r.epoch) revert Invalidated(id, pid);
        p.state = EXECUTED;
        r.commit = p.commit;
        emit Executed(id, pid, p.commit);
    }

    function approveReject(bytes12 id, uint256 pid, address[3] calldata guardians) external {
        Pending storage p = _pending[id][pid];
        if (p.state != OPEN) revert NotOpen(id, pid);
        if (_approve(id, guardians, keccak256(abi.encode(id, "reject", pid)))) {
            p.state = REJECTED;
            emit Rejected(id, pid);
        }
    }

    function approveRecover(bytes12 id, address newController, bytes calldata body, address[3] calldata guardians) external {
        Rec storage r = _recs[id];
        bytes32 c = keccak256(body);
        bytes32 action = keccak256(abi.encode(id, "recover", r.recoveries, newController, c));
        if (_approve(id, guardians, action)) {
            r.controller = newController;
            r.commit = c;
            r.recoveries += 1;
            if (r.batchInvalidate) r.epoch += 1;
            emit Recovered(id, newController, c, r.epoch, body);
        }
    }

    function _approve(bytes12 id, address[3] calldata guardians, bytes32 action) private returns (bool reached) {
        if (keccak256(abi.encode(guardians)) != _recs[id].guardiansHash) revert BadGuardians(id);
        uint256 bit;
        for (uint256 i = 0; i < 3; i++) {
            if (guardians[i] == msg.sender) bit = 1 << i;
        }
        if (bit == 0) revert NotGuardian(id);
        uint256 m = _approvals[action] | bit;
        _approvals[action] = m;
        uint256 n = (m & 1) + ((m >> 1) & 1) + ((m >> 2) & 1);
        return n >= 2;
    }

    function commitmentOf(bytes12 id) external view returns (bytes32) {
        return _recs[id].commit;
    }

    function controllerOf(bytes12 id) external view returns (address) {
        return _recs[id].controller;
    }

    function pendingOf(bytes12 id, uint256 pid) external view returns (bytes32 commit, uint64 eta, uint64 epoch, uint8 state) {
        Pending storage p = _pending[id][pid];
        return (p.commit, p.eta, p.epoch, p.state);
    }
}
