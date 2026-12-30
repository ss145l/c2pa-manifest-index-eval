// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ManifestCommit (proposed design)
/// @notice The chain keeps only what must be fresh and unforgeable: for each identifier, the hash
///         (commitment) of its latest index entry. The entry itself (storage URLs, manifest hash,
///         version) is signed by the registrant and handed out by any mirror, trusted or not.
///
///         Identifiers are self-certifying: key = keccak256(abi.encode(owner, salt)). Only `owner`
///         can ever write `key`, so registering first, or front-running a pending transaction,
///         gives an attacker a different key, never the victim's.
/// @dev Storage layout: _commit at slot 0; the commitment for key k sits at keccak256(k . 0).
///      One storage slot per identifier, so a light client needs a single storage proof.
contract ManifestCommit {
    mapping(bytes32 => bytes32) private _commit;

    /// Body is emitted so that anyone can rebuild a mirror from chain history.
    event Committed(bytes32 indexed key, bytes32 commitment, bytes body);

    function keyOf(address owner, bytes32 salt) public pure returns (bytes32) {
        return keccak256(abi.encode(owner, salt));
    }

    /// @notice Register or update: store keccak256(body) and emit the body.
    function commit(bytes32 salt, bytes calldata body) external returns (bytes32 key) {
        key = keyOf(msg.sender, salt);
        bytes32 c = keccak256(body);
        _commit[key] = c;
        emit Committed(key, c, body);
    }

    /// @notice Cheapest variant: store a commitment without emitting the body. Mirrors must then
    ///         receive the body from the registrant directly.
    function commitHash(bytes32 salt, bytes32 commitment) external returns (bytes32 key) {
        key = keyOf(msg.sender, salt);
        _commit[key] = commitment;
    }

    function commitmentOf(bytes32 key) external view returns (bytes32) {
        return _commit[key];
    }
}
