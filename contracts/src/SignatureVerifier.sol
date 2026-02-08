// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title SignatureVerifier — EIP-712 typed data signing + ECDSA recovery
/// @notice Verify off-chain signatures on-chain. Supports EIP-712, personal_sign, and nonce replay protection.
contract SignatureVerifier {
    bytes32 public immutable DOMAIN_SEPARATOR;
    string public constant NAME = "SignatureVerifier";
    string public constant VERSION = "1";

    bytes32 private constant TYPE_HASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant MESSAGE_TYPEHASH = keccak256("Message(address from,address to,uint256 value,uint256 nonce,uint256 deadline)");

    mapping(address => uint256) public nonces;
    mapping(bytes32 => bool) public usedHashes;

    event SignatureVerified(address indexed signer, bytes32 indexed hash);
    event NonceUsed(address indexed signer, uint256 nonce);

    constructor() {
        DOMAIN_SEPARATOR = keccak256(abi.encode(
            TYPE_HASH,
            keccak256(bytes(NAME)),
            keccak256(bytes(VERSION)),
            block.chainid,
            address(this)
        ));
    }

    /// @notice Verify an EIP-712 typed message signature
    function verifyTypedMessage(
        address _from,
        address _to,
        uint256 _value,
        uint256 _nonce,
        uint256 _deadline,
        bytes calldata _signature
    ) external returns (bool) {
        require(block.timestamp <= _deadline, "expired");
        require(_nonce == nonces[_from], "invalid nonce");

        bytes32 structHash = keccak256(abi.encode(MESSAGE_TYPEHASH, _from, _to, _value, _nonce, _deadline));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));

        require(!usedHashes[digest], "already used");
        address signer = _recover(digest, _signature);
        require(signer == _from, "invalid signature");

        usedHashes[digest] = true;
        nonces[_from]++;

        emit SignatureVerified(signer, digest);
        emit NonceUsed(_from, _nonce);
        return true;
    }

    /// @notice Verify a personal_sign (eth_sign) message
    function verifyPersonalSign(
        bytes32 _messageHash,
        bytes calldata _signature,
        address _expectedSigner
    ) external pure returns (bool) {
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", _messageHash));
        address signer = _recover(ethHash, _signature);
        return signer == _expectedSigner;
    }

    /// @notice Get the EIP-712 digest for a message (for off-chain signing)
    function getDigest(
        address _from,
        address _to,
        uint256 _value,
        uint256 _nonce,
        uint256 _deadline
    ) external view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(MESSAGE_TYPEHASH, _from, _to, _value, _nonce, _deadline));
        return keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
    }

    function _recover(bytes32 _hash, bytes calldata _sig) internal pure returns (address) {
        require(_sig.length == 65, "invalid sig length");
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(_sig.offset)
            s := calldataload(add(_sig.offset, 32))
            v := byte(0, calldataload(add(_sig.offset, 64)))
        }
        if (v < 27) v += 27;
        require(v == 27 || v == 28, "invalid v");
        require(uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0, "invalid s");

        address signer = ecrecover(_hash, v, r, s);
        require(signer != address(0), "invalid signature");
        return signer;
    }
}
