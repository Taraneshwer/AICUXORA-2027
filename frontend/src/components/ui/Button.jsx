import React, { forwardRef } from "react";

const VARIANTS = {
  primary: "bg-petrol text-sheet hover:bg-petrol-deep",
  secondary: "border border-edge bg-sheet text-ink hover:bg-well",
  quiet: "text-petrol hover:bg-petrol-soft",
};

/** Renders an anchor when `href` is given, a button otherwise. */
const Button = forwardRef(function Button(
  { variant = "secondary", icon: Icon, className = "", children, disabled, ...props },
  ref
) {
  const Tag = props.href ? "a" : "button";
  return (
    <Tag
      ref={ref}
      {...(Tag === "button" ? { type: "button", disabled } : {})}
      {...props}
      className={`inline-flex h-8 items-center justify-center gap-1.5 whitespace-nowrap rounded px-3 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:border-rule disabled:bg-well disabled:text-ink-3 ${VARIANTS[variant]} ${className}`}
    >
      {Icon && <Icon className="h-4 w-4 shrink-0" strokeWidth={1.75} aria-hidden="true" />}
      {children}
    </Tag>
  );
});

export default Button;
