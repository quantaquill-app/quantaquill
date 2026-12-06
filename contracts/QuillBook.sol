// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title QuillBook: public records for Quantaquill on Robinhood Chain.
/// @notice A write-only log. It holds no funds, has no owner, no admin, no storage and no tokens.
/// Every function only emits an event, so anyone can read the records with eth_getLogs.
///  - Key:     a Quantaquill key card (X-Wing + ML-DSA-65 + SLH-DSA public keys) with an ML-DSA-65
///             proof that the sender holds it. The latest Key from an address is its current key.
///  - Note:    a 32-byte hash. kind "QQN1" = SHA-256 of a file (notary), "QQC1" = SHA-256 of a claim.
///  - Message: an envelope encrypted in the browser to the recipient's key. Only ciphertext goes on chain.
contract QuillBook {
    event Key(address indexed owner, bytes card);
    event Note(address indexed by, bytes4 indexed kind, bytes32 indexed hash);
    event Message(address indexed to, address indexed from, bytes box);

    uint256 public constant MAX_KEY = 8192;
    uint256 public constant MAX_BOX = 16384;

    function publishKey(bytes calldata card) external {
        require(card.length > 0 && card.length <= MAX_KEY, "size");
        emit Key(msg.sender, card);
    }

    function note(bytes4 kind, bytes32 hash) external {
        require(hash != bytes32(0), "hash");
        emit Note(msg.sender, kind, hash);
    }

    function send(address to, bytes calldata box) external {
        require(to != address(0), "to");
        require(box.length > 0 && box.length <= MAX_BOX, "size");
        emit Message(to, msg.sender, box);
    }
}
