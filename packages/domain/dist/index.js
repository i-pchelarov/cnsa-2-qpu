export const algorithms = ['SHA-384', 'SHA-512', 'AES-256-GCM', 'ML-KEM-1024', 'ML-DSA-87', 'LMS'];
export function capabilities(p) {
    return {
        'SHA-384': ['digest', 'stream'], 'SHA-512': ['digest', 'stream'],
        'AES-256-GCM': ['encrypt', 'decrypt'], 'ML-KEM-1024': ['keygen', 'encapsulate', 'decapsulate'],
        'ML-DSA-87': ['keygen', 'sign', 'verify'], LMS: p.lms ? ['sign', 'verify'] : []
    };
}
