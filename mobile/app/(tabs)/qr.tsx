import { ScreenPlaceholder } from '../../components/ScreenPlaceholder';

export default function QrShieldScreen() {
  return (
    <ScreenPlaceholder
      icon="qr-code-outline"
      badge="Payload Inspection"
      title="QR Shield"
      subtitle="Inspect QR code destinations, domain WHOIS signals, and reputation before opening links."
    />
  );
}
