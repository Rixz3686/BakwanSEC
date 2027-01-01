import { SystemTweaksPanel } from "../components/SystemTweaksPanel";

interface FeaturesProps {
  isAdmin: boolean;
  onToast: (msg: string) => void;
}

export function Features({ isAdmin, onToast }: FeaturesProps) {
  return (
    <div className="flex h-[calc(100vh-96px)] min-h-[500px] flex-col gap-3">
      <SystemTweaksPanel section="features" isAdmin={isAdmin} onToast={onToast} />
    </div>
  );
}
