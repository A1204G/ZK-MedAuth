pragma circom 2.1.6;

include "./templates/medauth_core.circom";

component main {public [activeRoot, fwRoot, e, d, n, a, fwCheckEnabled]} = MedAuth(20, 8);
