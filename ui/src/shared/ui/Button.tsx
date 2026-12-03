import type { ButtonHTMLAttributes, PropsWithChildren } from "react";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "quiet";
}

export function Button({
  children,
  className = "",
  variant = "primary",
  type = "button",
  ...props
}: PropsWithChildren<ButtonProps>) {
  const classes = ["button", variant === "quiet" ? "button--quiet" : "", className]
    .filter(Boolean)
    .join(" ");

  return (
    <button className={classes} type={type} {...props}>
      {children}
    </button>
  );
}

