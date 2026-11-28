// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Contracts used by the tests and by the browser demo. None of them is part of the guard.

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// @dev Minimal ERC-20 with 6 decimals, plus a permit that accepts contract signatures.
contract MockToken {
    string public constant name = "Mock USD";
    string public constant symbol = "mUSD";
    uint8 public constant decimals = 6;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 amount);
    event Approval(address indexed owner, address indexed spender, uint256 amount);

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) allowance[from][msg.sender] = allowed - amount;
        _move(from, to, amount);
        return true;
    }

    function permitDigest(address owner, address spender, uint256 value) public view returns (bytes32) {
        return keccak256(abi.encode("permit", address(this), owner, spender, value));
    }

    /// @dev Like USDC v2.2: a contract owner authorises a permit through ERC-1271, with no transaction of its own.
    function permit1271(address owner, address spender, uint256 value, bytes calldata signature) external {
        require(
            IERC1271(owner).isValidSignature(permitDigest(owner, spender, value), signature) == 0x1626ba7e, "bad sig"
        );
        allowance[owner][spender] = value;
        emit Approval(owner, spender, value);
    }

    function _move(address from, address to, uint256 amount) internal {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}

/// @dev Run via delegatecall. Same shape as the Bybit payload: overwrite slot 0, the proxy's singleton pointer.
contract SingletonSwapper {
    function swap(address newSingleton) external {
        assembly {
            sstore(0, newSingleton)
        }
    }
}

contract Backdoor {
    function sweep(address payable to) external {
        to.transfer(address(this).balance);
    }
}

contract DummyModule { }
