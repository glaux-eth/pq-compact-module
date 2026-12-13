// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {CompactDigest} from "../src/lib/CompactDigest.sol";
import {FalconVectors} from "./FalconVectors.sol";
import {CompactKeyRegistry} from "../src/CompactKeyRegistry.sol";
import {CompactModuleV2} from "../src/CompactModuleV2.sol";
import {CompactCodec} from "../src/lib/CompactCodec.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";

address constant NICK = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
address constant EP = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
bytes32 constant RESERVE_PK_0 = 0x30427a38b41a990ced3b56ea8cc5e3edc4a4fcc544035f14b9943cbaecb4efe8;
bytes32 constant RESERVE_PK_1 = 0x5008be3e2182305ac8becc040441019256b3d9a6dbd7f8a0056497ed5051c33f;
bytes32 constant RESERVE_PK_2 = 0x3ae78e27e9fec4043de0322308de900c54fc1b4b4606f659b1e3e0b95b2cada4;
bytes32 constant RESERVE_PK_3 = 0x17f6053a5dd1a377747f7a9a793161b1a19a96818c30c23c05793192e25fe1e2;

bytes32 constant ROOT = keccak256(
    abi.encodePacked(
        hex"12",
        uint32(1),
        keccak256(abi.encodePacked(RESERVE_PK_0)),
        keccak256(abi.encodePacked(RESERVE_PK_1)),
        keccak256(abi.encodePacked(RESERVE_PK_2)),
        keccak256(abi.encodePacked(RESERVE_PK_3))
    )
);
bytes32 constant NEXT_ROOT = keccak256(
    abi.encodePacked(
        hex"12",
        uint32(2),
        keccak256(abi.encodePacked(RESERVE_PK_0)),
        keccak256(abi.encodePacked(RESERVE_PK_1)),
        keccak256(abi.encodePacked(RESERVE_PK_2)),
        keccak256(abi.encodePacked(RESERVE_PK_3))
    )
);
address constant SLH_VERIFIER = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
bytes4 constant AT_BIRTH = bytes4(keccak256("glaux.enrollAndSpend.v2"));
bytes4 constant EXEC = bytes4(keccak256("glaux.compactExec4337.v1"));
bytes4 constant UPGRADE = bytes4(keccak256("glaux.upgrade"));

function coreSlot(string memory name) pure returns (bytes32) {
    return bytes32(uint256(keccak256(abi.encodePacked("glaux.account.", name))) - 1);
}

function callChecked(address target, bytes memory data) returns (bytes memory result) {
    bool ok;
    (ok, result) = target.call(data);
    if (!ok) assembly ("memory-safe") { revert(add(result, 32), mload(result)) }
}

address constant IMPL = address(0xa001);
address constant CHECKS = 0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d;
address constant COLD = 0x3b7A0Ba150d21F5081Ad382E325D26a9536882da;
address constant P256 = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;

function cloneInitCode() pure returns (bytes memory) {
    return abi.encodePacked(
        hex"3d603480600a3d3981f33615603257363d3d373d3d3d363d73", IMPL, hex"5af43d82803e903d91603057fd5bf35b00"
    );
}

function reserveKeys() pure returns (bytes32[4] memory) {
    return [RESERVE_PK_0, RESERVE_PK_1, RESERVE_PK_2, RESERVE_PK_3];
}

function reserveIds() pure returns (bytes32[4] memory ids) {
    bytes32[4] memory keys = reserveKeys();
    for (uint256 i; i < 4; ++i) {
        ids[i] = keccak256(abi.encodePacked(keys[i]));
    }
}

function birthDigest(address account, bytes32 salt, uint8 i, bytes32 keyId) pure returns (bytes32) {
    bytes32 t = keccak256("GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)");
    return CompactDigest.wrapFor(account, keccak256(abi.encode(t, salt, i, keyId)));
}

interface IBirthVerifier {
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata message, bytes calldata sig)
        external
        view
        returns (bool);
}

interface IEntryPointFixture {
    function getUserOpHash(PackedUserOperation calldata op) external view returns (bytes32);
    function getNonce(address account, uint192 key) external view returns (uint256);
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function depositTo(address account) external payable;
    function balanceOf(address account) external view returns (uint256);
}

contract GasTokenFixture {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address account, uint256 amount) external {
        balanceOf[account] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract TokenPaymasterFixture {
    GasTokenFixture private immutable token;

    constructor(GasTokenFixture gasToken) {
        token = gasToken;
    }

    function validatePaymasterUserOp(PackedUserOperation calldata op, bytes32, uint256)
        external
        view
        returns (bytes memory, uint256)
    {
        require(msg.sender == EP);
        return (abi.encode(op.sender), 0);
    }

    function postOp(uint8, bytes calldata context, uint256 cost, uint256) external {
        require(msg.sender == EP);
        require(token.transferFrom(abi.decode(context, (address)), address(this), cost));
    }
}

abstract contract SingletonFixture is FalconVectors {
    address internal constant RECIPIENT = address(0xBEef01);
    uint40 internal constant EXPIRY = 5000;
    IEntryPointFixture internal constant entry = IEntryPointFixture(EP);
    bytes32 internal constant POLICY_TYPE = keccak256(
        "GlauxCompactPolicyV2(address verifier,bytes32 verifierCodeHash,uint8 suiteId,bytes32 keysHash,uint32 verifierGas,uint40 validAfter,uint40 validUntil,bytes32 domainTag)"
    );
    bytes32 internal constant OP_TYPE = keccak256(
        "GlauxCompactUserOpV1(bytes32 pqRoot,uint256 chainId,uint32 schemeEpoch,address scheme,bytes32 schemeCodeHash,bytes32 policyHash,bytes32 userOpHash,uint40 validUntil,uint8 seatA,uint8 seatB,uint8 voterIndex)"
    );
    CompactModuleV2 internal module;
    CompactKeyRegistry internal registry;
    address internal constant factory = address(0xa002);
    GasTokenFixture internal token;
    TokenPaymasterFixture internal paymaster;
    address internal account;
    bytes internal blob;
    bytes32 internal birthSalt;
    bytes32 internal commitment;
    CompactModuleV2.Policy internal policy;

    event log_named_uint(string key, uint256 val);
    event log_named_bytes32(string key, bytes32 val);

    function suite() internal pure virtual returns (uint8);

    function _nick(string memory name, bytes memory args) private returns (address target) {
        bytes memory code = bytes.concat(vm.getCode(name), args);
        bytes32 salt = keccak256(bytes(name));
        if (keccak256(bytes(name)) == keccak256("CompactModuleV2")) salt = keccak256("glaux.compact.module.v2");
        if (keccak256(bytes(name)) == keccak256("CompactKeyRegistry")) salt = keccak256("glaux.compact.registry.v2");
        target = address(bytes20(callChecked(NICK, abi.encodePacked(salt, code))));
        require(target == _predict(salt, code) && target.code.length != 0, "deployment");
    }

    function _predict(bytes32 salt, bytes memory code) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), NICK, salt, keccak256(code))))));
    }

    function _hash(CompactModuleV2.Policy memory p) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                POLICY_TYPE,
                p.verifier,
                p.verifierCodeHash,
                p.suiteId,
                p.keysHash,
                p.verifierGas,
                p.validAfter,
                p.validUntil,
                p.domainTag
            )
        );
    }

    function setUp() public virtual {
        vm.warp(1000);
        vm.etch(
            NICK,
            hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
        );
        vm.etch(EP, vm.getCode("glaux-core-out/EntryPoint.sol/EntryPoint.json"));
        bytes memory runtime = callChecked(EP, "");
        vm.etch(EP, runtime);
        registry = CompactKeyRegistry(_nick("CompactKeyRegistry", ""));
        module = CompactModuleV2(payable(_nick("CompactModuleV2", abi.encode(registry))));
        vm.etch(P256, vm.getDeployedCode("glaux-core-out/P256Verifier.sol/P256Verifier.json"));
        vm.etch(SLH_VERIFIER, vm.getDeployedCode("glaux-core-out/GlauxSlhVerifier.sol/GlauxSlhVerifier.json"));
        _constructCore(CHECKS, "GlauxChecks", abi.encode(P256, SLH_VERIFIER));
        _constructCore(COLD, "GlauxCold", abi.encode(P256, CHECKS));
        _constructCore(IMPL, "GlauxAccount", abi.encode(P256, COLD, CHECKS));
        _constructCore(factory, "GlauxEntry", abi.encode(IMPL));
        require(
            IMPL.codehash == 0x52292de1d9ab80cf8039b63e7a5277b53b041ef2320ffd843a0480caa2ed8052, "core fixture version"
        );
        require(
            factory.codehash == 0x2bc80a74ef2713f3af5a22e202fc2dcb5c2f2f7f9f9fa81ffda8d6114ef125f6,
            "entry fixture version"
        );
        token = GasTokenFixture(_nick("GasTokenFixture", ""));
        paymaster = TokenPaymasterFixture(_nick("TokenPaymasterFixture", abi.encode(token)));
        address verifier = _nick(suite() == 1 ? "Falcon512PaddedShake" : "Falcon512PaddedKeccak", "");
        string memory kats = _file(suite());
        blob = bytes.concat(
            hex"000400040004000400",
            json.parseJsonBytes(kats, ".vectors[0].hNtt1024"),
            json.parseJsonBytes(kats, ".vectors[1].hNtt1024"),
            json.parseJsonBytes(kats, ".vectors[2].hNtt1024"),
            json.parseJsonBytes(_vectors(), ".fourthNtt1024")
        );
        policy = CompactModuleV2.Policy(
            verifier,
            suite(),
            suite() == 1 ? 1_920_000 : 800_000,
            500,
            6000,
            verifier.codehash,
            keccak256(blob),
            bytes32("test policy")
        );
        commitment = _hash(policy);
        bytes memory init = cloneInitCode();
        bytes32 x = keccak256(abi.encodePacked(hex"11", ROOT, bytes32(0)));
        birthSalt = keccak256(abi.encodePacked(hex"1000", module, address(module).codehash, commitment, x));
        account = _predict(birthSalt, init);
        vm.deal(account, 1 ether);
    }

    /// @dev Copy the four v0.6 core build artifacts into glaux-core-out/v060/.
    /// Running their constructors materializes the deployment immutables and enforces the code pins.
    function _constructCore(address target, string memory name, bytes memory args) private {
        string memory artifact = string.concat("glaux-core-out/v060/", name, ".sol/", name, ".json");
        vm.etch(target, bytes.concat(vm.getCode(artifact), args));
        bytes memory code = callChecked(target, "");
        require(code.length != 0 && code.length <= 24_576);
        vm.etch(target, code);
    }

    function _vectors() internal view returns (string memory) {
        return vm.readFile(string.concat(VECTOR_DIR, "singleton_kats.json"));
    }

    function _signatures(string memory label, uint40 until) internal view returns (bytes memory) {
        string memory prefix = string.concat(".vectors.s", json.toString(suite()), ".", label);
        string memory kats = _vectors();
        return abi.encodePacked(
            until,
            uint8(0),
            uint8(1),
            json.parseJsonBytes(kats, string.concat(prefix, "[0]")),
            json.parseJsonBytes(kats, string.concat(prefix, "[1]"))
        );
    }

    function _payment() internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(1), RECIPIENT, uint8(1), uint8(1), uint32(35_000), uint24(0));
    }

    function _enrollData() internal view returns (bytes memory) {
        return abi.encodeCall(CompactModuleV2.enrollPolicy, (policy, blob));
    }

    function _birth(bytes memory trailing) internal {
        require(abi.decode(callChecked(address(factory), _birthWire(trailing)), (address)) == account);
    }

    function _birthWire(bytes memory trailing) internal view returns (bytes memory) {
        bytes memory head = abi.encodePacked(
            uint8(0), uint32(1), reserveIds(), bytes32(0), module, address(module).codehash, commitment
        );
        string memory path = string.concat(".proofs.s", json.toString(suite()));
        bytes memory proofs = json.parseJsonBytes(_vectors(), path);
        return abi.encodePacked(birthSalt, uint16(head.length + proofs.length), head, proofs, trailing);
    }

    function _trailing(bool empty) internal view returns (bytes memory) {
        bytes memory e = abi.encode(policy, blob);
        return abi.encodePacked(
            AT_BIRTH,
            uint16(e.length),
            e,
            _signatures(empty ? "empty" : "spend", empty ? type(uint40).max : EXPIRY),
            empty ? bytes(hex"00") : _payment()
        );
    }

    function _spendData(string memory label) internal view returns (bytes memory) {
        return bytes.concat(CompactCodec.SEL_COMPACT_SPEND, _signatures(label, EXPIRY), _payment());
    }

    function _operation(uint256 nonce, bool sponsored) internal view returns (PackedUserOperation memory op) {
        op.sender = account;
        op.nonce = nonce;
        bytes32 context = keccak256(
            abi.encode(account, block.chainid, module, address(module).codehash, uint32(1), ROOT, commitment)
        );
        op.callData = abi.encodePacked(EXEC, keccak256(abi.encode(context, nonce)), _payment());
        op.accountGasLimits = bytes32(uint256(8_000_000) << 128 | 420_000);
        op.gasFees = bytes32(uint256(1) << 128 | 1);
        op.preVerificationGas = 100_000;
        if (sponsored) op.paymasterAndData = abi.encodePacked(paymaster, uint128(150_000), uint128(150_000));
    }

    function _counterfactualOp() internal view returns (PackedUserOperation memory op) {
        op = _operation(0, false);
        op.accountGasLimits = bytes32(uint256(12_000_000) << 128 | 420_000);
        op.initCode = abi.encodePacked(factory, _birthWire(_trailing(true)));
    }

    function _snapshot() internal view returns (bytes32[8] memory words) {
        string[8] memory names =
            ["state", "module", "moduleHash", "pqScheme", "pqSchemeHash", "pqRoot", "published", "initPolicy"];
        for (uint256 i; i < 8; ++i) {
            words[i] = vm.load(account, coreSlot(names[i]));
        }
    }

    function _assertFrame(bytes32[8] memory before_, uint256 delta) internal view {
        before_[0] = bytes32(uint256(before_[0]) + delta);
        require(keccak256(abi.encode(before_)) == keccak256(abi.encode(_snapshot())), "core frame");
    }
}
