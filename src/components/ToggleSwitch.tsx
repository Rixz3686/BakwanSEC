interface ToggleSwitchProps {
  checked: boolean;
  onChange: () => void;
  ariaLabel: string;
  disabled?: boolean;
  size?: "sm" | "md" | "lg";
  checkedBg?: string;
  uncheckedBg?: string;
  uncheckedBorder?: string;
}

const SIZE_CLASSES = {
  sm: {
    track: "h-[20px] w-[36px] p-[3px]",
    thumb: "h-[14px] w-[14px]",
    translateOn: "translate-x-[16px]",
  },
  md: {
    track: "h-[22px] w-[40px] p-[3px]",
    thumb: "h-[16px] w-[16px]",
    translateOn: "translate-x-[18px]",
  },
  lg: {
    track: "h-[24px] w-[44px] p-[3px]",
    thumb: "h-[18px] w-[18px]",
    translateOn: "translate-x-[20px]",
  },
} as const;

export function ToggleSwitch({
  checked,
  onChange,
  ariaLabel,
  disabled = false,
  size = "md",
  checkedBg = "var(--accent)",
  uncheckedBg = "var(--border-subtle)",
  uncheckedBorder,
}: ToggleSwitchProps) {
  const dims = SIZE_CLASSES[size];

  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={onChange}
      className={`relative inline-flex shrink-0 cursor-pointer items-center rounded-full transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 disabled:cursor-not-allowed disabled:opacity-50 ${dims.track}`}
      style={{
        backgroundColor: checked ? checkedBg : uncheckedBg,
        boxShadow: !checked && uncheckedBorder ? `inset 0 0 0 1px ${uncheckedBorder}` : undefined,
      }}
    >
      <span
        className={`pointer-events-none block rounded-full bg-white shadow-xs transition-transform duration-150 ${dims.thumb} ${
          checked ? dims.translateOn : "translate-x-0"
        }`}
      />
    </button>
  );
}
