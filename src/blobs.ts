/**
 * Backend-agnostic interface for ciphertext-only attachment blob storage
 * (docs/ARCHITECTURE.md §5.5).
 */
export interface BlobStore {
  put(key: string, data: Uint8Array): Promise<void>;
  get(key: string): Promise<Uint8Array | null>;
  delete(key: string): Promise<void>;
  deleteMany(keys: string[]): Promise<void>;
}

const R2_MAX_DELETE_BATCH = 1000;

export class R2BlobStore implements BlobStore {
  private readonly bucket: R2Bucket;

  constructor(bucket: R2Bucket) {
    this.bucket = bucket;
  }

  async put(key: string, data: Uint8Array): Promise<void> {
    await this.bucket.put(key, data);
  }

  async get(key: string): Promise<Uint8Array | null> {
    const obj = await this.bucket.get(key);
    if (!obj) return null;
    return new Uint8Array(await obj.arrayBuffer());
  }

  async delete(key: string): Promise<void> {
    await this.bucket.delete(key);
  }

  async deleteMany(keys: string[]): Promise<void> {
    if (keys.length === 0) return;
    for (let i = 0; i < keys.length; i += R2_MAX_DELETE_BATCH) {
      await this.bucket.delete(keys.slice(i, i + R2_MAX_DELETE_BATCH));
    }
  }
}
