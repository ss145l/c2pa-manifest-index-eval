// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title ManifestIndex
/// @notice RQ2: maps a C2PA manifest identifier to its current storage locations.
///         The whole entry is kept in contract storage, so a light client can verify
///         it with eth_getProof against a trusted state root.
/// @dev Storage layout (checked with `forge inspect ManifestIndex storageLayout`):
///      _entries at slot 0; for key k the entry starts at base = keccak256(k . 0)
///        base+0 : manifestHash
///        base+1 : registrant (low 20 bytes) | version (next 8 bytes)
///        base+2 : updatedAt
///        base+3 : urls (Solidity string encoding)
contract ManifestIndex {
    struct Entry {
        bytes32 manifestHash;
        address registrant;
        uint64 version;
        uint64 updatedAt;
        string urls; // storage URLs separated by "\n"
    }

    mapping(bytes32 => Entry) private _entries;

    event Registered(bytes32 indexed key, address indexed registrant, bytes32 manifestHash, string urls);
    event Updated(bytes32 indexed key, uint64 version, bytes32 manifestHash, string urls);

    error AlreadyRegistered(bytes32 key);
    error NotRegistrant(bytes32 key);
    error StaleVersion(uint64 current, uint64 proposed);

    /// @notice First registration of a key. Whoever registers first becomes the registrant.
    function register(bytes32 key, bytes32 manifestHash, string calldata urls) external {
        Entry storage e = _entries[key];
        if (e.registrant != address(0)) revert AlreadyRegistered(key);
        e.manifestHash = manifestHash;
        e.registrant = msg.sender;
        e.version = 1;
        e.updatedAt = uint64(block.timestamp);
        e.urls = urls;
        emit Registered(key, msg.sender, manifestHash, urls);
    }

    /// @notice Change the storage locations. Only the registrant, and only to a larger version.
    function update(bytes32 key, bytes32 manifestHash, string calldata urls, uint64 newVersion) external {
        Entry storage e = _entries[key];
        if (e.registrant != msg.sender) revert NotRegistrant(key);
        if (newVersion <= e.version) revert StaleVersion(e.version, newVersion);
        e.manifestHash = manifestHash;
        e.version = newVersion;
        e.updatedAt = uint64(block.timestamp);
        e.urls = urls;
        emit Updated(key, newVersion, manifestHash, urls);
    }

    function get(bytes32 key)
        external
        view
        returns (bytes32 manifestHash, address registrant, uint64 version, uint64 updatedAt, string memory urls)
    {
        Entry storage e = _entries[key];
        return (e.manifestHash, e.registrant, e.version, e.updatedAt, e.urls);
    }
}

/// @title ManifestIndexLog
/// @notice Cheaper variant for the cost comparison: only the hash of the URL list is kept in
///         storage; the URLs themselves live in event logs. Reading the URLs then depends on
///         log history, which execution clients may expire (EIP-4444).
contract ManifestIndexLog {
    struct Head {
        bytes32 manifestHash;
        address registrant;
        uint64 version;
        bytes32 urlsHash;
    }

    mapping(bytes32 => Head) private _heads;

    event Published(bytes32 indexed key, uint64 version, bytes32 manifestHash, string urls);

    error AlreadyRegistered(bytes32 key);
    error NotRegistrant(bytes32 key);
    error StaleVersion(uint64 current, uint64 proposed);

    function register(bytes32 key, bytes32 manifestHash, string calldata urls) external {
        Head storage h = _heads[key];
        if (h.registrant != address(0)) revert AlreadyRegistered(key);
        h.manifestHash = manifestHash;
        h.registrant = msg.sender;
        h.version = 1;
        h.urlsHash = keccak256(bytes(urls));
        emit Published(key, 1, manifestHash, urls);
    }

    function update(bytes32 key, bytes32 manifestHash, string calldata urls, uint64 newVersion) external {
        Head storage h = _heads[key];
        if (h.registrant != msg.sender) revert NotRegistrant(key);
        if (newVersion <= h.version) revert StaleVersion(h.version, newVersion);
        h.manifestHash = manifestHash;
        h.version = newVersion;
        h.urlsHash = keccak256(bytes(urls));
        emit Published(key, newVersion, manifestHash, urls);
    }

    function head(bytes32 key) external view returns (bytes32, address, uint64, bytes32) {
        Head storage h = _heads[key];
        return (h.manifestHash, h.registrant, h.version, h.urlsHash);
    }
}
