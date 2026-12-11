/**
 * Run code as though on another platform: `process.platform` set for the
 * call, and put back after it, even when it throws. Whatever reads the
 * platform when it runs (`paths.ts`'s `pathPlatform`) sees the one set here;
 * Node's `path` module chose its flavour when it loaded and does not.
 */
export function onPlatform<T>(platform: NodeJS.Platform, fn: () => T): T {
    const original = Object.getOwnPropertyDescriptor(process, 'platform');
    if (original === undefined) throw new Error('process.platform has no descriptor');
    Object.defineProperty(process, 'platform', { ...original, value: platform });
    try {
        return fn();
    } finally {
        Object.defineProperty(process, 'platform', original);
    }
}

/** `onPlatform` for an async call: the platform stays set until it settles. */
export async function onPlatformAsync<T>(platform: NodeJS.Platform, fn: () => Promise<T>): Promise<T> {
    const original = Object.getOwnPropertyDescriptor(process, 'platform');
    if (original === undefined) throw new Error('process.platform has no descriptor');
    Object.defineProperty(process, 'platform', { ...original, value: platform });
    try {
        return await fn();
    } finally {
        Object.defineProperty(process, 'platform', original);
    }
}
