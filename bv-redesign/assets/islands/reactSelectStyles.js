/**
 * react-select, dressed in the Crystalline design system.
 *
 * This is the worked example of the rule in
 * reference/third-party-widgets.md: a widget that takes a style object gets
 * `var(--color-*)` STRINGS, never colours resolved in JavaScript. A CSS
 * variable re-resolves when the data-theme attribute changes, so the control
 * follows the toggle with no re-render, no context and no event listener --
 * which matters because an island is often mounted by its own createRoot with
 * no provider above it.
 *
 * react-select otherwise ships hard-coded light colours and stays white in
 * dark mode.
 *
 * Usage: <Select styles={selectStyles} menuPortalTarget={document.body} ... />
 *
 * menuPortalTarget is not optional inside a glass card: the card's
 * backdrop-filter creates a stacking context that clips the menu.
 */
const selectStyles = {
  control: (base, state) => ({
    ...base,
    minHeight: 42,
    backgroundColor: "var(--color-input-bg)",
    borderColor: state.isFocused
      ? "var(--color-brand-indigo)"
      : "var(--color-border-input)",
    boxShadow: state.isFocused ? "0 0 0 3px var(--color-focus-ring)" : "none",
    "&:hover": {
      borderColor: state.isFocused
        ? "var(--color-brand-indigo)"
        : "var(--color-border-input)",
    },
  }),
  valueContainer: (base) => ({
    ...base,
    padding: "2px 10px",
  }),
  singleValue: (base) => ({
    ...base,
    color: "var(--color-text)",
  }),
  input: (base) => ({
    ...base,
    color: "var(--color-text)",
  }),
  placeholder: (base) => ({
    ...base,
    color: "var(--color-text-placeholder)",
  }),
  menu: (base) => ({
    ...base,
    backgroundColor: "var(--color-card-opaque)",
    border: "1px solid var(--color-border)",
    boxShadow: "0 4px 12px var(--color-shadow-lg)",
  }),
  menuPortal: (base) => ({
    ...base,
    zIndex: 1055,
  }),
  // The selected row is a solid fill under text, so it takes the primary
  // button pair: --color-brand-indigo is a border and focus hue, and white on
  // it is short of AA in dark mode.
  option: (base, state) => ({
    ...base,
    backgroundColor: state.isSelected
      ? "var(--color-btn-primary-bg)"
      : state.isFocused
        ? "var(--color-surface-hover)"
        : "transparent",
    color: state.isSelected
      ? "var(--color-btn-primary-text)"
      : "var(--color-text)",
    "&:active": {
      backgroundColor: state.isSelected
        ? "var(--color-btn-primary-bg)"
        : "var(--color-surface-active)",
    },
  }),
  multiValue: (base) => ({
    ...base,
    backgroundColor: "var(--color-user-bg)",
  }),
  multiValueLabel: (base) => ({
    ...base,
    color: "var(--color-text)",
  }),
  multiValueRemove: (base) => ({
    ...base,
    color: "var(--color-text-muted)",
    "&:hover": {
      backgroundColor: "var(--color-badge-red-bg)",
      color: "var(--color-badge-red-text)",
    },
  }),
  indicatorSeparator: (base) => ({
    ...base,
    backgroundColor: "var(--color-border)",
  }),
  dropdownIndicator: (base) => ({
    ...base,
    color: "var(--color-text-muted)",
    "&:hover": { color: "var(--color-text)" },
  }),
  clearIndicator: (base) => ({
    ...base,
    color: "var(--color-text-muted)",
    "&:hover": { color: "var(--color-error-text)" },
  }),
  loadingIndicator: (base) => ({
    ...base,
    color: "var(--color-text-muted)",
  }),
  noOptionsMessage: (base) => ({
    ...base,
    color: "var(--color-text-muted)",
  }),
  loadingMessage: (base) => ({
    ...base,
    color: "var(--color-text-muted)",
  }),
}

// Error variant: the red border must win over both the resting and the
// hover branch of control(), which re-asserts its own borderColor.
// Focus must stay visible on a red field: the border deepens to the text
// red and the ring uses the border red (--color-error-bg is near-white in
// light mode and would vanish against the form).
export const invalidSelectStyles = {
  ...selectStyles,
  control: (base, state) => {
    const border = state.isFocused
      ? "var(--color-error-text)"
      : "var(--color-error-border)"
    return {
      ...selectStyles.control(base, state),
      borderColor: border,
      boxShadow: state.isFocused
        ? "0 0 0 3px var(--color-error-border)"
        : "none",
      "&:hover": { borderColor: border },
    }
  },
}

export default selectStyles
