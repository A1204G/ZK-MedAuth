pragma circom 2.1.6;

include "./templates/medauth_core.circom";

// Default production circuit (depth 16 active-device tree, depth 8 firmware tree)
component main {public [activeRoot, fwRoot, e, d, n, a, fwCheckEnabled]} = MedAuth(16, 8);
