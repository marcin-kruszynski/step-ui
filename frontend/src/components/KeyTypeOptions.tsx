export default function KeyTypeOptions({ compact = false }: { compact?: boolean }) {
  return <>
    <option value="ec-p384">{compact ? 'ECDSA P-384' : 'ECDSA P-384 (recommended)'}</option>
    <option value="rsa-3072">RSA-3072</option>
    <optgroup label="Post-quantum signatures">
      <option value="ml-dsa-44">ML-DSA-44</option>
      <option value="ml-dsa-65">ML-DSA-65</option>
      <option value="ml-dsa-87">ML-DSA-87</option>
    </optgroup>
    <optgroup label="Compatibility">
      <option value="ec-p256">ECDSA P-256</option>
      <option value="rsa-2048">RSA-2048</option>
    </optgroup>
  </>
}
