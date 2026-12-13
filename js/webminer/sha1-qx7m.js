/**
 * Optimized SHA-1 implementation for Duino-Coin web mining (v5.4).
 *
 * 3-tier mining engine (selected automatically per browser):
 *   1. wasm-simd   — WebAssembly SIMD128 4-way parallel SHA-1 (2021/2023+ browsers)
 *   2. wasm-scalar — Scalar WebAssembly SHA-1 (2017+ browsers)
 *   3. js          — Optimized pure-JS fallback (if WebAssembly is unavailable/blocked)
 *
 * Algorithmic optimizations (shared across all three tiers):
 *   - Prefix midstate: precomputes W[0..9] and rounds 0–9 once per job (-12.5% rounds)
 *   - Round-76 early-exit filter: rejects non-matches via a76 == ROL2(expected[4]-H4) (-5% rounds)
 *   - Incremental XOR schedule delta: exploits GF(2) linearity of W[10..75] on digit increments
 *   - 5-round unrolled compression & in-place ASCII digit counter
 *
 * Sources for the inlined WASM binaries live in src/sha1_simd.c and src/sha1_scalar.c
 * (reproducible via src/build_wasm.sh).
 */

const SHA1 = (function () {
    'use strict';

    // Initial hash values (FIPS 180-4)
    const H0 = 0x67452301;
    const H1 = 0xEFCDAB89;
    const H2 = 0x98BADCFE;
    const H3 = 0x10325476;
    const H4 = 0xC3D2E1F0;

    // Round constants
    const K0 = 0x5A827999;
    const K1 = 0x6ED9EBA1;
    const K2 = 0x8F1BBCDC;
    const K3 = 0xCA62C1D6;

    // Inlined WebAssembly binaries (populated by src/build_wasm.sh)
    const WASM_SIMD_B64 = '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';
    const WASM_SCALAR_B64 = 'AGFzbQEAAAABDgNgAAF/YAAAYAJ/fwF/AwUEAAABAgQFAXABAQEFAwEAAgYIAX8BQYCABAsHSQUGbWVtb3J5AgAOZ2V0X3ByZWZpeF9wdHIAABBnZXRfZXhwZWN0ZWRfcHRyAAELcHJlcGFyZV9qb2IAAgptaW5lX3JhbmdlAAMK0jMECABBkICEgAALCABBwICEgAALtw4BC38jgICAgABBsAJrIgAkgICAgABBACEBAkBBAC0A8OqEgAANAEEAQQE6APDqhIAAIABBKGohAgNAIABCADcDOCAAQgA3AzAgAEIANwMoIAAgAUF8cWoiA0GAgIAIIAFBA3QiBHY2AiggAEIANwMgIABCADcDGCAAQgA3AxAgAEIANwMIIABCADcDACAEQRhxIQVBACEGA0AgACAGaiIEQcAAaiAEQSBqKAIAIARBNGooAgBzIARBCGooAgBzIAQoAgBzQQF3NgIAIAZBBGoiBkHwAUcNAAsgAUGoCmxB4IOEgABqIgcgAkGIAvwKAAAgAEIANwM4IABCADcDMCAAQgA3AyggA0GAgIAYIAV2NgIoIABCADcDICAAQgA3AxggAEIANwMQIABCADcDCCAAQgA3AwBBACEGA0AgACAGaiIEQcAAaiAEQSBqKAIAIARBNGooAgBzIARBCGooAgBzIAQoAgBzQQF3NgIAIAZBBGoiBkHwAUcNAAsgB0GIAmogAkGIAvwKAAAgAEIANwM4IABCADcDMCAAQgA3AyggA0GAgIA4IAV2NgIoIABCADcDICAAQgA3AxggAEIANwMQIABCADcDCCAAQgA3AwBBACEGA0AgACAGaiIEQcAAaiAEQSBqKAIAIARBNGooAgBzIARBCGooAgBzIAQoAgBzQQF3NgIAIAZBBGoiBkHwAUcNAAsgB0GQBGogAkGIAvwKAAAgAEIANwM4IABCADcDMCAAQgA3AyggA0GAgID4ACAFdjYCKCAAQgA3AyAgAEIANwMYIABCADcDECAAQgA3AwggAEIANwMAQQAhBgNAIAAgBmoiBEHAAGogBEEgaigCACAEQTRqKAIAcyAEQQhqKAIAcyAEKAIAc0EBdzYCACAGQQRqIgZB8AFHDQALIAdBmAZqIAJBiAL8CgAAIABCADcDOCAAQgA3AzAgAEIANwMoIANBgICAyAAgBXY2AiggAEIANwMgIABCADcDGCAAQgA3AxAgAEIANwMIIABCADcDAEEAIQYDQCAAIAZqIgRBwABqIARBIGooAgAgBEE0aigCAHMgBEEIaigCAHMgBCgCAHNBAXc2AgAgBkEEaiIGQfABRw0ACyAHQaAIaiACQYgC/AoAACABQQFqIgFBCkcNAAsLQQBBACgCkICEgAAiBCAEQRB4c0GA/oN4cUEIdiAEQQh4czYC4ICEgABBAEEAKAKUgISAACIEIARBEHhzQYD+g3hxQQh2IARBCHhzNgLkgISAAEEAQQAoApiAhIAAIgQgBEEQeHNBgP6DeHFBCHYgBEEIeHM2AuiAhIAAQQBBACgCnICEgAAiBCAEQRB4c0GA/oN4cUEIdiAEQQh4czYC7ICEgABBAEEAKAKggISAACIEIARBEHhzQYD+g3hxQQh2IARBCHhzNgLwgISAAEEAQQAoAqSAhIAAIgQgBEEQeHNBgP6DeHFBCHYgBEEIeHMiBTYC9ICEgABBAEEAKAKogISAACIEIARBEHhzQYD+g3hxQQh2IARBCHhzIgc2AviAhIAAQQBBACgCrICEgAAiBCAEQRB4c0GA/oN4cUEIdiAEQQh4cyIINgL8gISAAEEAQQAoArCAhIAAIgQgBEEQeHNBgP6DeHFBCHYgBEEIeHMiCTYCgIGEgABBAEIANwKUgYSAAEEAQQAoAsCAhIAAQf+568V5ajYCwIOEgABBAEEAKALEgISAAEH3qMmBAWo2AsSDhIAAQQBBACgCtICEgAAiBCAEQRB4c0GA/oN4cUEIdiAEQQh4cyIKNgKEgYSAAEEAQQAoAuCAhIAAQbOx0v15aiIEQQV3QQAoAuSAhIAAakGNmsO1BmoiBkEFdyAEQaLEiJECcUHi1c3fB3NqQQAoAuiAhIAAakGXrfWZf2oiAUEFdyAEQR53IgRBwJHFzgVzIAZxQcCRxc4Fc2pBACgC7ICEgABqQfvI17N9aiICQQV3IAQgBkEedyIGcyABcSAEc2pBACgC8ICEgABqQdmEz6J7aiIDQQV3IARqIAYgAUEedyIEcyACcSAGc2ogBWpBmfOJ1AVqIgVBHnciATYCsIOEgABBACAFQQV3IAZqIAQgAkEedyIGcyADcSAEc2ogB2pBmfOJ1AVqIgJBHnciBzYCrIOEgABBACACQQV3IARqIAYgA0EedyIEcyAFcSAGc2ogCGpBmfOJ1AVqIgNBHnc2AqiDhIAAQQAgA0EFdyAGaiAEIAFzIAJxIARzaiAJakGZ84nUBWoiBjYCpIOEgABBACAGQQV3IARqIAEgB3MgA3EgAXNqIApqQZnzidQFajYCoIOEgABBAEEAKALIgISAAEGCxpS6Bmo2AsiDhIAAQQBBACgCzICEgABBite2/n5qNgLMg4SAAEEAQQAoAtCAhIAAQZC8tOEDaiIENgLQg4SAAEEAIARBAnc2AtSDhIAAIABBsAJqJICAgIAAC4QlASp/I4CAgIAAQSBrIQICQCABDQBBfw8LQQAhA0HAAiEEIAAhBQNAIAJBFGogA2ogBSAFQQpuIgZBCmxrQTByOgAAIARBCGohBCADQQFqIQMgBUEJSyEHIAYhBSAHDQALIANBf2ohCCADQQNxIQdBACEGAkACQCADQQRJDQBBACEGQQAgA0F8cWshCSACQRRqIANqIQogAkEIaiEFA0AgBSAKIAZqIgtBf2otAAA6AAAgBUEBaiALQX5qLQAAOgAAIAVBAmogC0F9ai0AADoAACAFQQNqIAZBfGoiBiAKai0AADoAACAFQQRqIQUgCSAGRw0ACyAHRQ0BQQAgBmshBgsgAkEUaiAGayADakF/aiEFIAJBCGogBmohBgNAIAYgBS0AADoAACAFQX9qIQUgBkEBaiEGIAdBf2oiBw0ACwsgAkEUaiADaiEFAkBBAEEMIANrIAhBCksbIgZFDQAgBUEAIAb8CwALAkAgA0UNACACQRRqIAJBCGogA/wKAAALIAVBgAE6AABBACAENgKcgYSAAEEAIAIoABQiBSAFQRB4c0GA/oN4cUEIdiAFQQh4czYCiIGEgABBACACKAAYIgUgBUEQeHNBgP6DeHFBCHYgBUEIeHM2AoyBhIAAQQAgAigAHCIFIAVBEHhzQYD+g3hxQQh2IAVBCHhzNgKQgYSAAEGQfiEFA0AgBUGQg4SAAGogBUHwgoSAAGooAgAgBUGEg4SAAGooAgBzIAVB2IKEgABqKAIAcyAFQdCChIAAaigCAHNBAXc2AgAgBUEEaiIFDQALQQAoAqSDhIAAIgdBHnciDEEAKAKgg4SAACIGQR53Ig1zIQ4gBkEFd0EAKAKwg4SAAGpBACgCrIOEgAAiBEEAKAKog4SAACIFcyAHcSAEc2pBmfOJ1AVqIQ8gAEEBaiEQQQAoAtSDhIAAIhFBBXchEiAFQZnzidQFaiETIA1BmfOJ1AVqIRQgDEGZ84nUBWohFSAEIAwgBXMgBnEgBXNqQZnzidQFaiEWIAJBEWohF0EAKALMg4SAACEYQQAoAsiDhIAAIRlBACgCxIOEgAAhGkEAKALAg4SAACEbIBFBHnciHEEAKALQg4SAAEYhHUEAIQgDQCADQagKbEG4+YOAAGohHgJAA0ACQEEAKAKMg4SAACIfQQAoAviChIAAIiBBACgC5IKEgAAiIUEAKALQgoSAACIiQQAoAryChIAAQQAoAqiChIAAQQAoApSChIAAQQAoAoCChIAAQQAoAuyBhIAAQQAoAtiBhIAAQQAoAsSBhIAAQQAoArCBhIAAQQAoAoiBhIAAIA9qIgZBHnciBUEAKAKcgYSAAGogFUEAKAKUgYSAAGogFkEAKAKMgYSAAGogBkEFd2oiBCAFIA1zcSANc2ogE0EAKAKQgYSAAGogBiAOcSAMc2ogBEEFd2oiB0EFd2oiCyAHQR53IgYgBEEedyIEc3EgBHNqIBRBACgCmIGEgABqIAcgBCAFc3EgBXNqIAtBBXdqIgpBBXdqQZnzidQFaiIJQR53IgVqQQAoAqSBhIAAIAZqIAkgCkEedyIHIAtBHnciC3NxIAtzaiAEQQAoAqCBhIAAaiAKIAsgBnNxIAZzaiAJQQV3akGZ84nUBWoiBkEFd2pBmfOJ1AVqIgRBHnciCiAGQR53IglzQQAoAqiBhIAAIAtqIAYgBSAHc3EgB3NqIARBBXdqQZnzidQFaiIGc2pBACgCrIGEgAAgB2ogBCAJIAVzcSAFc2ogBkEFd2pBmfOJ1AVqIgVBBXdqQaHX5/YGaiIEQR53IgdqQQAoAriBhIAAIApqIAVBHnciCyAGQR53IgZzIARzakEAKAK0gYSAACAJaiAGIApzIAVzaiAEQQV3akGh1+f2BmoiBUEFd2pBodfn9gZqIgRBHnciCiAFQR53IglzQQAoAryBhIAAIAZqIAcgC3MgBXNqIARBBXdqQaHX5/YGaiIFc2pBACgCwIGEgAAgC2ogCSAHcyAEc2ogBUEFd2pBodfn9gZqIgZBBXdqQaHX5/YGaiIEQR53IgdqQQAoAsyBhIAAIApqIAZBHnciCyAFQR53IgVzIARzakEAKALIgYSAACAJaiAFIApzIAZzaiAEQQV3akGh1+f2BmoiBkEFd2pBodfn9gZqIgRBHnciCiAGQR53IglzQQAoAtCBhIAAIAVqIAcgC3MgBnNqIARBBXdqQaHX5/YGaiIFc2pBACgC1IGEgAAgC2ogCSAHcyAEc2ogBUEFd2pBodfn9gZqIgZBBXdqQaHX5/YGaiIEQR53IgdqQQAoAuCBhIAAIApqIAZBHnciCyAFQR53IgVzIARzakEAKALcgYSAACAJaiAFIApzIAZzaiAEQQV3akGh1+f2BmoiBkEFd2pBodfn9gZqIgRBHnciCiAGQR53IglzQQAoAuSBhIAAIAVqIAcgC3MgBnNqIARBBXdqQaHX5/YGaiIFc2pBACgC6IGEgAAgC2ogCSAHcyAEc2ogBUEFd2pBodfn9gZqIgZBBXdqQaHX5/YGaiIEQR53IgdqQQAoAvyBhIAAIAZBHnciC2pBACgC8IGEgAAgCWogBUEedyIFIApzIAZzaiAEQQV3akGh1+f2BmoiBkEedyIJIAdzQQAoAvSBhIAAIApqIAsgBXMgBHNqIAZBBXdqQaHX5/YGaiIEc2pBACgC+IGEgAAgBWogByALcyAGc2ogBEEFd2pBodfn9gZqIgVBBXdqQaHX5/YGaiIGQQV3aiAFIARBHnciBHIgCXEgBSAEcXJqQdz57vh4aiIHQR53IgtqQQAoAoyChIAAIAVBHnciBWpBACgChIKEgAAgCWogBiAFciAEcSAGIAVxcmogB0EFd2pB3Pnu+HhqIgogC3IgBkEedyIGcSAKIAtxcmpBACgCiIKEgAAgBGogByAGciAFcSAHIAZxcmogCkEFd2pB3Pnu+HhqIgVBBXdqQdz57vh4aiIEIAVBHnciB3IgCkEedyIKcSAEIAdxcmpBACgCkIKEgAAgBmogBSAKciALcSAFIApxcmogBEEFd2pB3Pnu+HhqIgVBBXdqQdz57vh4aiIGQR53IgtqQQAoAqCChIAAIARBHnciBGpBACgCmIKEgAAgCmogBSAEciAHcSAFIARxcmogBkEFd2pB3Pnu+HhqIgogC3IgBUEedyIFcSAKIAtxcmpBACgCnIKEgAAgB2ogBiAFciAEcSAGIAVxcmogCkEFd2pB3Pnu+HhqIgZBBXdqQdz57vh4aiIEIAZBHnciB3IgCkEedyIKcSAEIAdxcmpBACgCpIKEgAAgBWogBiAKciALcSAGIApxcmogBEEFd2pB3Pnu+HhqIgVBBXdqQdz57vh4aiIGQR53IgtqQQAoArSChIAAIARBHnciBGpBACgCrIKEgAAgCmogBSAEciAHcSAFIARxcmogBkEFd2pB3Pnu+HhqIgogC3IgBUEedyIFcSAKIAtxcmpBACgCsIKEgAAgB2ogBiAFciAEcSAGIAVxcmogCkEFd2pB3Pnu+HhqIgZBBXdqQdz57vh4aiIEIAZBHnciB3IgCkEedyIKcSAEIAdxcmpBACgCuIKEgAAgBWogBiAKciALcSAGIApxcmogBEEFd2pB3Pnu+HhqIgVBBXdqQdz57vh4aiIGQR53IgtqQQAoAsSChIAAIAdqIAYgBUEedyIJciAEQR53IgRxIAYgCXFyakEAKALAgoSAACAKaiAFIARyIAdxIAUgBHFyaiAGQQV3akHc+e74eGoiBUEFd2pB3Pnu+HhqIgZBHnciCiAFQR53IgdzQQAoAsiChIAAIARqIAUgC3IgCXEgBSALcXJqIAZBBXdqQdz57vh4aiIFc2pBACgCzIKEgAAgCWogBiAHciALcSAGIAdxcmogBUEFd2pB3Pnu+HhqIgZBBXdqQdaDi9N8aiIEQR53IgtqQQAoAtiChIAAIiMgCmogBkEedyIJIAVBHnciBXMgBHNqQQAoAtSChIAAIiQgB2ogBSAKcyAGc2ogBEEFd2pB1oOL03xqIgZBBXdqQdaDi9N8aiIEQR53IgcgBkEedyIKc0EAKALcgoSAACIlIAVqIAsgCXMgBnNqIARBBXdqQdaDi9N8aiIFc2pBACgC4IKEgAAiJiAJaiAKIAtzIARzaiAFQQV3akHWg4vTfGoiBkEFd2pB1oOL03xqIgRBHnciC2pBACgC7IKEgAAgB2ogBkEedyIJIAVBHnciBXMgBHNqQQAoAuiChIAAIApqIAUgB3MgBnNqIARBBXdqQdaDi9N8aiIGQQV3akHWg4vTfGoiBEEedyIHIAZBHnciCnNBACgC8IKEgAAiJyAFaiALIAlzIAZzaiAEQQV3akHWg4vTfGoiBXNqQQAoAvSChIAAIiggCWogCiALcyAEc2ogBUEFd2pB1oOL03xqIgZBBXdqQdaDi9N8aiIEQR53IgtqQQAoAoCDhIAAIAdqIAZBHnciCSAFQR53IgVzIARzakEAKAL8goSAACIpIApqIAUgB3MgBnNqIARBBXdqQdaDi9N8aiIGQQV3akHWg4vTfGoiBEEedyIKIAZBHnciB3NBACgChIOEgAAiKiAFaiALIAlzIAZzaiAEQQV3akHWg4vTfGoiBXNqQQAoAoiDhIAAIisgCWogByALcyAEc2ogBUEFd2pB1oOL03xqIgZBBXdqQdaDi9N8aiARRw0AQQAgJiAjcyAgcyAfc0EBdyIJNgKYg4SAAEEAICUgJHMgKHMgK3NBAXciHzYClIOEgABBACAjICJzICdzICpzQQF3IgQ2ApCDhIAAQQAgISAlcyApcyAEc0EBdyIjNgKcg4SAACAjIAZBHnciC2ogBCAHaiAFQR53IgUgCnMgBnNqIBJqQdaDi9N8aiIGQR53IgcgHHMgHyAKaiALIAVzIBFzaiAGQQV3akHWg4vTfGoiBHNqIAkgBWogHCALcyAGc2ogBEEFd2pB1oOL03xqIgVBBXdqQdaDi9N8aiAbRw0AIAUgGkcNACAEQR53IBlHDQAgByAYRw0AIB0NAgsgHiELIAMhCgJAIAhBAWoiJSABRw0AQX8PCwNAIAJBCGogCkF/aiIJaiIFLQAAIgdBUGpB/wFxIgYtAICAhIAAIQQCQCAGQQhLDQAgBSAHQQFqOgAAIAsgBEGIAmxqIQdBACEFA0AgBUGIgYSAAGoiBiAGKAIAIAcgBWoiBigCAHM2AgAgBUGMgYSAAGoiBCAEKAIAIAZBBGooAgBzNgIAIAVBkIGEgABqIgQgBCgCACAGQQhqKAIAczYCACAFQQxqIgVBiAJHDQALICUhCAwCCyAFQTA6AAAgCyAEQYgCbGohB0EAIQUDQCAFQYiBhIAAaiIGIAYoAgAgByAFaiIGKAIAczYCACAFQYyBhIAAaiIEIAQoAgAgBkEEaigCAHM2AgAgBUGQgYSAAGoiBCAEKAIAIAZBCGooAgBzNgIAIAVBDGoiBUGIAkcNAAsgC0HYdWohCyAKQQJJIQUgCSEKIAVFDQALCyAQIAhqIQVBACEDQQEhByACQRRqIQsgFyEKA0AgAkEUaiADIgRqIAUgBUEKbiIJQQpsa0EwcjoAACALIiNBAWohCyAKIgZBAWohCiAHIh5BAWohByAEQQFqIQMgBUEJSyEIIAkhBSAIDQALQQAhCwJAAkAgHkEESQ0AIANBA3EhCiAeQXxxIQdBACELA0AgAkEIaiALaiIFIAZBA2otAAA6AAAgBUEBaiAGQQJqLQAAOgAAIAVBAmogBkEBai0AADoAACAFQQNqIAYtAAA6AAAgBkF8aiEGIAcgC0EEaiILRw0ACyAKRQ0BCyAeQQNxIQcgIyALayEFIAJBCGogC2ohBgNAIAYgBS0AADoAACAFQX9qIQUgBkEBaiEGIAdBf2oiBw0ACwsgAkEUaiADaiEFAkBBAEELIARrIARBCksbIgZFDQAgBUEAIAb8CwALAkAgA0UNACACQRRqIAJBCGogA/wKAAALIAVBgAE6AABBACADQQN0QcACajYCnIGEgABBACACKAAUIgUgBUEQeHNBgP6DeHFBCHYgBUEIeHM2AoiBhIAAQQAgAigAGCIFIAVBEHhzQYD+g3hxQQh2IAVBCHhzNgKMgYSAAEEAIAIoABwiBSAFQRB4c0GA/oN4cUEIdiAFQQh4czYCkIGEgABBkH4hBQNAIAVBkIOEgABqIAVB8IKEgABqKAIAIAVBhIOEgABqKAIAcyAFQdiChIAAaigCAHMgBUHQgoSAAGooAgBzQQF3NgIAIAVBBGoiBQ0ACyAlIQgMAQsLIAggAGoLCxIBAEGAgAQLCgABAAIAAQADAAQ=';

    // Cached compiled modules per worker/realm
    let cachedSimdModule = null;
    let cachedScalarModule = null;
    let wasmProbed = false;

    function decodeBase64(b64) {
        if (!b64) return null;
        if (typeof atob === 'function') {
            const bin = atob(b64);
            const out = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
            return out;
        }
        if (typeof Buffer !== 'undefined') {
            return new Uint8Array(Buffer.from(b64, 'base64'));
        }
        return null;
    }

    function probeWasmModules() {
        if (wasmProbed) return;
        wasmProbed = true;
        if (typeof WebAssembly === 'undefined' || typeof WebAssembly.Module !== 'function') return;

        if (WASM_SIMD_B64) {
            try {
                cachedSimdModule = new WebAssembly.Module(decodeBase64(WASM_SIMD_B64));
            } catch (e) {
                cachedSimdModule = null;
            }
        }
        if (WASM_SCALAR_B64) {
            try {
                cachedScalarModule = new WebAssembly.Module(decodeBase64(WASM_SCALAR_B64));
            } catch (e) {
                cachedScalarModule = null;
            }
        }
    }

    // Precomputed XOR schedule deltas for the pure-JS fallback (lazy-initialized)
    const INC_DELTA_IDX = new Uint8Array([0, 1, 0, 2, 0, 1, 0, 3, 0, 4]);
    const DELTA_VALS = [1, 3, 7, 15, 9];
    let jsDeltas = null;

    function getJsDeltas() {
        if (jsDeltas) return jsDeltas;
        jsDeltas = [];
        for (let pos = 0; pos < 10; pos++) {
            const wordIdx = 10 + (pos >> 2);
            const shift = (3 - (pos & 3)) * 8;
            for (let di = 0; di < 5; di++) {
                const w = new Int32Array(76);
                w[wordIdx] = DELTA_VALS[di] << shift;
                for (let t = 16; t < 76; t++) {
                    const x = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16];
                    w[t] = (x << 1) | (x >>> 31);
                }
                jsDeltas.push(w);
            }
        }
        return jsDeltas;
    }

    function writeDigits(buf, num) {
        if (num < 10) { buf[0] = 48 + num; return 1; }
        let len = 0;
        let n = num;
        while (n > 0) {
            buf[len++] = 48 + (n % 10);
            n = (n / 10) | 0;
        }
        for (let i = 0, j = len - 1; i < j; i++, j--) {
            const tmp = buf[i]; buf[i] = buf[j]; buf[j] = tmp;
        }
        return len;
    }

    function Context(opts) {
        this.h = new Int32Array(5);
        this.W = new Int32Array(80);
        this.buffer = new Uint8Array(64);

        // Pure-JS job state
        this._r10 = new Int32Array(5);
        this._target = new Int32Array(5);
        this._reqA76 = 0;
        this._digits = new Uint8Array(12);
        this._suffix = new Uint8Array(12);

        // Select fastest available engine
        const force = opts && opts.forceEngine;
        this.engine = 'js';
        this._wasm = null;

        if (force !== 'js') {
            probeWasmModules();
            let mod = null;
            let name = 'js';
            if (force === 'wasm-simd') {
                mod = cachedSimdModule; name = 'wasm-simd';
            } else if (force === 'wasm-scalar') {
                mod = cachedScalarModule; name = 'wasm-scalar';
            } else if (cachedSimdModule) {
                mod = cachedSimdModule; name = 'wasm-simd';
            } else if (cachedScalarModule) {
                mod = cachedScalarModule; name = 'wasm-scalar';
            }

            if (mod) {
                try {
                    const inst = new WebAssembly.Instance(mod);
                    const ex = inst.exports;
                    this._wasm = {
                        ex: ex,
                        memU8: new Uint8Array(ex.memory.buffer),
                        memU32: new Uint32Array(ex.memory.buffer),
                        pPtr: ex.get_prefix_ptr(),
                        ePtr: ex.get_expected_ptr() >>> 2
                    };
                    this.engine = name;
                } catch (e) {
                    this._wasm = null;
                    this.engine = 'js';
                }
            }
        }
    }

    /**
     * Prepare a DUCO-S1 job with a 40-byte ASCII prefix and 5-word expected hash.
     */
    Context.prototype.prepareJob = function (prefixBytes, expectedH) {
        if (this._wasm) {
            const wm = this._wasm;
            wm.memU8.set(prefixBytes, wm.pPtr);
            for (let i = 0; i < 5; i++) wm.memU32[wm.ePtr + i] = expectedH[i] >>> 0;
            wm.ex.prepare_job();
            return;
        }

        const W = this.W;
        for (let t = 0; t < 10; t++) {
            const i = t * 4;
            W[t] = (prefixBytes[i] << 24) | (prefixBytes[i + 1] << 16) |
                   (prefixBytes[i + 2] << 8) | prefixBytes[i + 3];
        }
        W[13] = 0;
        W[14] = 0;

        let a = H0, b = H1, c = H2, d = H3, e = H4;
        for (let t = 0; t < 10; t++) {
            const tmp = ((((a << 5) | (a >>> 27)) + (d ^ (b & (c ^ d))) + e + K0 + W[t]) | 0);
            e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = tmp;
        }
        this._r10[0] = a; this._r10[1] = b; this._r10[2] = c; this._r10[3] = d; this._r10[4] = e;

        this._target[0] = (expectedH[0] - H0) | 0;
        this._target[1] = (expectedH[1] - H1) | 0;
        this._target[2] = (expectedH[2] - H2) | 0;
        this._target[3] = (expectedH[3] - H3) | 0;
        this._target[4] = (expectedH[4] - H4) | 0;
        this._reqA76 = (this._target[4] << 2) | (this._target[4] >>> 30);
    };

    Context.prototype._rebuildJsSchedule = function (digits, len) {
        const W = this.W;
        const s = this._suffix;
        for (let i = 0; i < len; i++) s[i] = digits[i];
        s[len] = 0x80;
        for (let i = len + 1; i < 12; i++) s[i] = 0;
        W[10] = (s[0] << 24) | (s[1] << 16) | (s[2] << 8) | s[3];
        W[11] = (s[4] << 24) | (s[5] << 16) | (s[6] << 8) | s[7];
        W[12] = (s[8] << 24) | (s[9] << 16) | (s[10] << 8) | s[11];
        W[15] = (40 + len) << 3;
        for (let t = 16; t < 76; t++) {
            const x = W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16];
            W[t] = (x << 1) | (x >>> 31);
        }
    };

    /**
     * Search nonces in [start, start + count). Returns the matching nonce or -1.
     */
    Context.prototype.mineRange = function (start, count) {
        if (count <= 0) return -1;
        if (this._wasm) {
            return this._wasm.ex.mine_range(start >>> 0, count >>> 0);
        }

        const W = this.W;
        const digits = this._digits;
        const deltas = getJsDeltas();
        let len = writeDigits(digits, start);
        this._rebuildJsSchedule(digits, len);

        const r0 = this._r10[0], r1 = this._r10[1], r2 = this._r10[2], r3 = this._r10[3], r4 = this._r10[4];
        const reqA76 = this._reqA76;

        for (let i = 0; i < count; i++) {
            let a = r0, b = r1, c = r2, d = r3, e = r4;

            for (let t = 10; t < 20; t += 5) {
                e = (e + ((a << 5) | (a >>> 27)) + (d ^ (b & (c ^ d))) + K0 + W[t]) | 0; b = (b << 30) | (b >>> 2);
                d = (d + ((e << 5) | (e >>> 27)) + (c ^ (a & (b ^ c))) + K0 + W[t + 1]) | 0; a = (a << 30) | (a >>> 2);
                c = (c + ((d << 5) | (d >>> 27)) + (b ^ (e & (a ^ b))) + K0 + W[t + 2]) | 0; e = (e << 30) | (e >>> 2);
                b = (b + ((c << 5) | (c >>> 27)) + (a ^ (d & (e ^ a))) + K0 + W[t + 3]) | 0; d = (d << 30) | (d >>> 2);
                a = (a + ((b << 5) | (b >>> 27)) + (e ^ (c & (d ^ e))) + K0 + W[t + 4]) | 0; c = (c << 30) | (c >>> 2);
            }
            for (let t = 20; t < 40; t += 5) {
                e = (e + ((a << 5) | (a >>> 27)) + (b ^ c ^ d) + K1 + W[t]) | 0; b = (b << 30) | (b >>> 2);
                d = (d + ((e << 5) | (e >>> 27)) + (a ^ b ^ c) + K1 + W[t + 1]) | 0; a = (a << 30) | (a >>> 2);
                c = (c + ((d << 5) | (d >>> 27)) + (e ^ a ^ b) + K1 + W[t + 2]) | 0; e = (e << 30) | (e >>> 2);
                b = (b + ((c << 5) | (c >>> 27)) + (d ^ e ^ a) + K1 + W[t + 3]) | 0; d = (d << 30) | (d >>> 2);
                a = (a + ((b << 5) | (b >>> 27)) + (c ^ d ^ e) + K1 + W[t + 4]) | 0; c = (c << 30) | (c >>> 2);
            }
            for (let t = 40; t < 60; t += 5) {
                e = (e + ((a << 5) | (a >>> 27)) + ((b & c) | (d & (b | c))) + K2 + W[t]) | 0; b = (b << 30) | (b >>> 2);
                d = (d + ((e << 5) | (e >>> 27)) + ((a & b) | (c & (a | b))) + K2 + W[t + 1]) | 0; a = (a << 30) | (a >>> 2);
                c = (c + ((d << 5) | (d >>> 27)) + ((e & a) | (b & (e | a))) + K2 + W[t + 2]) | 0; e = (e << 30) | (e >>> 2);
                b = (b + ((c << 5) | (c >>> 27)) + ((d & e) | (a & (d | e))) + K2 + W[t + 3]) | 0; d = (d << 30) | (d >>> 2);
                a = (a + ((b << 5) | (b >>> 27)) + ((c & d) | (e & (c | d))) + K2 + W[t + 4]) | 0; c = (c << 30) | (c >>> 2);
            }
            for (let t = 60; t < 75; t += 5) {
                e = (e + ((a << 5) | (a >>> 27)) + (b ^ c ^ d) + K3 + W[t]) | 0; b = (b << 30) | (b >>> 2);
                d = (d + ((e << 5) | (e >>> 27)) + (a ^ b ^ c) + K3 + W[t + 1]) | 0; a = (a << 30) | (a >>> 2);
                c = (c + ((d << 5) | (d >>> 27)) + (e ^ a ^ b) + K3 + W[t + 2]) | 0; e = (e << 30) | (e >>> 2);
                b = (b + ((c << 5) | (c >>> 27)) + (d ^ e ^ a) + K3 + W[t + 3]) | 0; d = (d << 30) | (d >>> 2);
                a = (a + ((b << 5) | (b >>> 27)) + (c ^ d ^ e) + K3 + W[t + 4]) | 0; c = (c << 30) | (c >>> 2);
            }
            e = (e + ((a << 5) | (a >>> 27)) + (b ^ c ^ d) + K3 + W[75]) | 0; b = (b << 30) | (b >>> 2);

            if (e === reqA76) {
                for (let t = 76; t < 80; t++) {
                    const x = W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16];
                    W[t] = (x << 1) | (x >>> 31);
                }
                d = (d + ((e << 5) | (e >>> 27)) + (a ^ b ^ c) + K3 + W[76]) | 0; a = (a << 30) | (a >>> 2);
                c = (c + ((d << 5) | (d >>> 27)) + (e ^ a ^ b) + K3 + W[77]) | 0; e = (e << 30) | (e >>> 2);
                b = (b + ((c << 5) | (c >>> 27)) + (d ^ e ^ a) + K3 + W[78]) | 0; d = (d << 30) | (d >>> 2);
                a = (a + ((b << 5) | (b >>> 27)) + (c ^ d ^ e) + K3 + W[79]) | 0; c = (c << 30) | (c >>> 2);
                const tgt = this._target;
                if (a === tgt[0] && b === tgt[1] && c === tgt[2] && d === tgt[3] && e === tgt[4]) {
                    return start + i;
                }
            }

            if (i + 1 === count) break;
            let pos = len - 1;
            while (pos >= 0) {
                const dv = digits[pos] - 48;
                const mask = deltas[pos * 5 + INC_DELTA_IDX[dv]];
                if (dv < 9) {
                    digits[pos] = 48 + dv + 1;
                    for (let t = 10; t < 76; t++) W[t] ^= mask[t];
                    break;
                } else {
                    digits[pos] = 48;
                    for (let t = 10; t < 76; t++) W[t] ^= mask[t];
                    pos--;
                }
            }
            if (pos < 0) {
                len = writeDigits(digits, start + i + 1);
                this._rebuildJsSchedule(digits, len);
            }
        }
        return -1;
    };

    /**
     * Process one 64-byte block through the SHA-1 compression function.
     */
    Context.prototype._compress = function (block, offset) {
        const W = this.W;
        const h = this.h;

        for (let t = 0; t < 16; t++) {
            const i = offset + t * 4;
            W[t] = (block[i] << 24) | (block[i + 1] << 16) | (block[i + 2] << 8) | block[i + 3];
        }
        for (let t = 16; t < 80; t++) {
            const x = W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16];
            W[t] = (x << 1) | (x >>> 31);
        }

        let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];

        for (let t = 0; t < 20; t++) {
            const tmp = ((((a << 5) | (a >>> 27)) + (d ^ (b & (c ^ d))) + e + K0 + W[t]) | 0);
            e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = tmp;
        }
        for (let t = 20; t < 40; t++) {
            const tmp = ((((a << 5) | (a >>> 27)) + (b ^ c ^ d) + e + K1 + W[t]) | 0);
            e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = tmp;
        }
        for (let t = 40; t < 60; t++) {
            const tmp = ((((a << 5) | (a >>> 27)) + ((b & c) | (d & (b | c))) + e + K2 + W[t]) | 0);
            e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = tmp;
        }
        for (let t = 60; t < 80; t++) {
            const tmp = ((((a << 5) | (a >>> 27)) + (b ^ c ^ d) + e + K3 + W[t]) | 0);
            e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = tmp;
        }

        h[0] = (h[0] + a) | 0;
        h[1] = (h[1] + b) | 0;
        h[2] = (h[2] + c) | 0;
        h[3] = (h[3] + d) | 0;
        h[4] = (h[4] + e) | 0;
    };

    /**
     * Hash a short message (< 56 bytes) and compare against expected hash words.
     * Kept for backwards compatibility; prefer prepareJob() + mineRange() for mining.
     */
    Context.prototype.hashShortCompare = function (data, length, expectedH) {
        const h = this.h;
        const block = this.buffer;

        h[0] = H0; h[1] = H1; h[2] = H2; h[3] = H3; h[4] = H4;

        for (let i = 0; i < length; i++) block[i] = data[i];
        block[length] = 0x80;
        block.fill(0, length + 1, 56);

        const bitLen = length << 3;
        block[56] = 0; block[57] = 0; block[58] = 0; block[59] = 0;
        block[60] = (bitLen >>> 24) & 0xFF;
        block[61] = (bitLen >>> 16) & 0xFF;
        block[62] = (bitLen >>> 8) & 0xFF;
        block[63] = bitLen & 0xFF;

        this._compress(block, 0);

        return h[0] === expectedH[0] &&
               h[1] === expectedH[1] &&
               h[2] === expectedH[2] &&
               h[3] === expectedH[3] &&
               h[4] === expectedH[4];
    };

    /**
     * One-shot hash. Returns a 20-byte Uint8Array.
     */
    Context.prototype.hash = function (data) {
        const h = this.h;
        h[0] = H0; h[1] = H1; h[2] = H2; h[3] = H3; h[4] = H4;

        const len = data.length;
        let offset = 0;

        while (offset + 64 <= len) {
            this._compress(data, offset);
            offset += 64;
        }

        const remaining = len - offset;
        const block = this.buffer;
        for (let i = 0; i < remaining; i++) block[i] = data[offset + i];
        block[remaining] = 0x80;

        const bitLen = len << 3;
        if (remaining >= 56) {
            block.fill(0, remaining + 1, 64);
            this._compress(block, 0);
            block.fill(0, 0, 56);
            block[56] = 0; block[57] = 0; block[58] = 0; block[59] = 0;
            block[60] = (bitLen >>> 24) & 0xFF;
            block[61] = (bitLen >>> 16) & 0xFF;
            block[62] = (bitLen >>> 8) & 0xFF;
            block[63] = bitLen & 0xFF;
            this._compress(block, 0);
        } else {
            block.fill(0, remaining + 1, 56);
            block[56] = 0; block[57] = 0; block[58] = 0; block[59] = 0;
            block[60] = (bitLen >>> 24) & 0xFF;
            block[61] = (bitLen >>> 16) & 0xFF;
            block[62] = (bitLen >>> 8) & 0xFF;
            block[63] = bitLen & 0xFF;
            this._compress(block, 0);
        }

        const out = new Uint8Array(20);
        for (let i = 0; i < 5; i++) {
            out[i * 4]     = (h[i] >>> 24) & 0xFF;
            out[i * 4 + 1] = (h[i] >>> 16) & 0xFF;
            out[i * 4 + 2] = (h[i] >>> 8) & 0xFF;
            out[i * 4 + 3] = h[i] & 0xFF;
        }
        return out;
    };

    Context.prototype.digestBytes = function (out) {
        const h = this.h;
        out = out || new Uint8Array(20);
        for (let i = 0; i < 5; i++) {
            out[i * 4]     = (h[i] >>> 24) & 0xFF;
            out[i * 4 + 1] = (h[i] >>> 16) & 0xFF;
            out[i * 4 + 2] = (h[i] >>> 8) & 0xFF;
            out[i * 4 + 3] = h[i] & 0xFF;
        }
        return out;
    };

    return { Context: Context };
})();

// Export for Web Worker / browser global
if (typeof self !== 'undefined') self.SHA1 = SHA1;
if (typeof window !== 'undefined') window.SHA1 = SHA1;
