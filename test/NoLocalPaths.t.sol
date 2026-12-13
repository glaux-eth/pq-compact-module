// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {TestBase, Vm} from "./TestBase.sol";

/// @dev Regression: committed sources must not embed absolute developer-machine paths.
/// foundry*.toml cannot be read through cheatcodes, so the config files rely on review.
contract NoLocalPathsTest is TestBase {
    uint256 private constant NOT_FOUND = type(uint256).max;

    function test_sourcesEmbedNoAbsoluteMachinePaths() public view {
        _scan("src");
        _scan("test");
    }

    function _scan(string memory dir) internal view {
        // Needles are split so this file does not match itself.
        string memory macHome = string.concat("/Use", "rs/");
        string memory unixHome = string.concat("/ho", "me/");
        Vm.DirEntry[] memory entries = vm.readDir(dir, 8);
        uint256 files;
        for (uint256 i; i < entries.length; ++i) {
            Vm.DirEntry memory e = entries[i];
            require(bytes(e.errorMessage).length == 0, e.errorMessage);
            if (e.isDir) continue;
            string memory content = vm.readFile(e.path);
            bool leaked = vm.indexOf(content, macHome) != NOT_FOUND || vm.indexOf(content, unixHome) != NOT_FOUND;
            require(!leaked, string.concat("absolute local path in ", e.path));
            ++files;
        }
        require(files != 0, "path scan found no files");
    }
}
