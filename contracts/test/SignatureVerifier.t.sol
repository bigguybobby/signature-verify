// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/SignatureVerifier.sol";

contract SignatureVerifierTest is Test {
    SignatureVerifier sv;
    uint256 signerPk = 0xA11CE;
    address signer;
    address bob = makeAddr("bob");

    function setUp() public {
        sv = new SignatureVerifier();
        signer = vm.addr(signerPk);
    }

    function _signTyped(address to, uint256 value, uint256 nonce, uint256 deadline) internal view returns (bytes memory) {
        bytes32 digest = sv.getDigest(signer, to, value, nonce, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, digest);
        return abi.encodePacked(r, s, v);
    }

    // ─── EIP-712 ─────────────────────────────────────────────────────
    function test_verifyTypedMessage() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _signTyped(bob, 100, 0, deadline);

        bool ok = sv.verifyTypedMessage(signer, bob, 100, 0, deadline, sig);
        assertTrue(ok);
        assertEq(sv.nonces(signer), 1);
    }

    function test_verifyTyped_expired() public {
        uint256 deadline = block.timestamp - 1;
        bytes memory sig = _signTyped(bob, 100, 0, deadline);

        vm.expectRevert(bytes("expired"));
        sv.verifyTypedMessage(signer, bob, 100, 0, deadline, sig);
    }

    function test_verifyTyped_invalidNonce() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _signTyped(bob, 100, 1, deadline); // nonce 1, expected 0

        vm.expectRevert(bytes("invalid nonce"));
        sv.verifyTypedMessage(signer, bob, 100, 1, deadline, sig);
    }

    function test_verifyTyped_wrongSigner() public {
        uint256 deadline = block.timestamp + 1 hours;
        // Sign with signer but claim it's from bob
        bytes32 digest = sv.getDigest(bob, signer, 100, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        vm.expectRevert(bytes("invalid signature"));
        sv.verifyTypedMessage(bob, signer, 100, 0, deadline, sig);
    }

    function test_verifyTyped_replayProtection() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _signTyped(bob, 100, 0, deadline);

        sv.verifyTypedMessage(signer, bob, 100, 0, deadline, sig);

        // Replay fails (nonce incremented)
        vm.expectRevert(bytes("invalid nonce"));
        sv.verifyTypedMessage(signer, bob, 100, 0, deadline, sig);
    }

    function test_verifyTyped_sequential() public {
        uint256 deadline = block.timestamp + 1 hours;

        bytes memory sig0 = _signTyped(bob, 100, 0, deadline);
        sv.verifyTypedMessage(signer, bob, 100, 0, deadline, sig0);

        bytes memory sig1 = _signTyped(bob, 200, 1, deadline);
        sv.verifyTypedMessage(signer, bob, 200, 1, deadline, sig1);

        assertEq(sv.nonces(signer), 2);
    }

    function test_verifyTyped_invalidSigLength() public {
        uint256 deadline = block.timestamp + 1 hours;
        vm.expectRevert(bytes("invalid sig length"));
        sv.verifyTypedMessage(signer, bob, 100, 0, deadline, hex"0011");
    }

    // ─── personal_sign ───────────────────────────────────────────────
    function test_verifyPersonalSign() public view {
        bytes32 msgHash = keccak256("hello world");
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", msgHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, ethHash);
        bytes memory sig = abi.encodePacked(r, s, v);

        bool ok = sv.verifyPersonalSign(msgHash, sig, signer);
        assertTrue(ok);
    }

    function test_verifyPersonalSign_wrongSigner() public view {
        bytes32 msgHash = keccak256("hello");
        bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", msgHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, ethHash);
        bytes memory sig = abi.encodePacked(r, s, v);

        bool ok = sv.verifyPersonalSign(msgHash, sig, bob);
        assertFalse(ok);
    }

    // ─── Views ───────────────────────────────────────────────────────
    function test_getDigest_deterministic() public view {
        bytes32 d1 = sv.getDigest(signer, bob, 100, 0, 9999);
        bytes32 d2 = sv.getDigest(signer, bob, 100, 0, 9999);
        assertEq(d1, d2);
    }

    function test_getDigest_different() public view {
        bytes32 d1 = sv.getDigest(signer, bob, 100, 0, 9999);
        bytes32 d2 = sv.getDigest(signer, bob, 200, 0, 9999);
        assertTrue(d1 != d2);
    }

    function test_domainSeparator() public view {
        assertTrue(sv.DOMAIN_SEPARATOR() != bytes32(0));
    }

    function test_nonces_initial() public view {
        assertEq(sv.nonces(signer), 0);
    }
}
