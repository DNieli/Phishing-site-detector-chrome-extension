/// <reference types="vite/client" />
/// <reference types="chrome" />

interface ImportMetaEnv {
  readonly VT_API_KEY?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
