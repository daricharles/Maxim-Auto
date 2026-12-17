/* Searchable select — dependency-free progressive enhancement of a native
 * <select> (single or multiple).
 *
 * The native element stays in the DOM (visually hidden, out of the tab order)
 * and remains the source of truth: every pick writes back to it and dispatches
 * a bubbling "change" event, so form serialization, autosave listeners, htmx
 * triggers and code reading `select.value` keep working unchanged.
 *
 * Changes made from outside are picked up where the DOM makes that possible:
 * a "change" event on the select (dispatch one after setting `select.value`),
 * a form reset, the disabled attribute, and options added or removed. A bare
 * `select.value = x` with no event cannot be observed.
 *
 * A multiple select renders as removable chips and keeps its dropdown open so
 * several options can be picked in a row. Styling lives in the "Forms" section
 * of crystalline.css, so it is available on every page that links the core
 * stylesheet, with no per-page bundle.
 *
 * Install it only where a select-enhancement library is being removed, or where
 * a list is long enough to need search. A short list keeps the native element.
 */

let uid = 0

// parsed once; cloned per row instead of an innerHTML SVG parse per row
const CHECK_TEMPLATE = document.createElement("template")
CHECK_TEMPLATE.innerHTML =
  '<svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.5 8.5l3.5 3.5 7.5-8"/></svg>'

export default function Select(select, options = {}) {
  if (!select) return null
  if (select.dataset.ssEnhanced) return select.ssSelect || null
  return new SearchableSelect(select, options)
}

class SearchableSelect {
  constructor(select, { placeholder } = {}) {
    this.select = select
    this.multiple = select.multiple
    this.placeholder =
      placeholder ||
      select.getAttribute("placeholder") ||
      select.dataset.placeholder ||
      "Select…"
    this.id = select.id || `ss-${++uid}`
    this.isOpen = false
    this.activeIndex = -1
    this.activeRow = null
    this.options = [] // cached per open, each with its prebuilt row node
    this.headings = [] // group heading nodes, rebuilt with the rows
    this.visible = [] // options currently shown in the dropdown
    // every listener this widget adds is registered with this signal, so
    // destroy() can drop them in one go — including the ones on nodes that
    // outlive the widget (document, the field's <label>)
    this.listeners = new AbortController()

    select.dataset.ssEnhanced = "true"
    select.ssSelect = this // so code replacing a region can destroy() it
    this.build()
    this.bind()
    this.renderValue()
  }

  /* Undo the enhancement: drop all listeners, remove the replacement UI and
     hand the native <select> back. Safe to call more than once. */
  destroy() {
    this.listeners.abort()
    this.observer.disconnect()
    this.clearInvalid()
    this.wrap.remove()
    this.select.classList.remove("ss-native")
    restoreAttribute(this.select, "tabindex", this.nativeTabIndex)
    restoreAttribute(this.select, "aria-hidden", this.nativeAriaHidden)
    delete this.select.dataset.ssEnhanced
    delete this.select.ssSelect
    this.isOpen = false
  }

  build() {
    this.wrap = document.createElement("div")
    this.wrap.className = "searchable-select"

    // The collapsed control is only a trigger: it opens the popup and hands
    // focus to the search box, which is the combobox proper.
    this.control = document.createElement("div")
    this.control.className = "ss-control"
    this.control.id = `${this.id}-control`
    this.control.setAttribute("role", "button")
    this.control.setAttribute("aria-haspopup", "listbox")
    this.control.setAttribute("aria-expanded", "false")
    this.control.setAttribute("aria-controls", `${this.id}-listbox`)
    // tabIndex / aria-disabled are kept in sync by renderValue()

    this.values = document.createElement("div")
    this.values.className = "ss-values"

    const caret = document.createElement("span")
    caret.className = "ss-caret"
    caret.innerHTML =
      '<svg width="11" height="9" viewBox="0 0 12 8" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1.5 2l4.5 4.5L10.5 2"/></svg>'

    this.control.append(this.values, caret)

    this.menu = document.createElement("div")
    this.menu.className = "ss-menu"
    this.menu.hidden = true

    const searchWrap = document.createElement("div")
    searchWrap.className = "ss-search-wrap"
    this.search = document.createElement("input")
    this.search.type = "text"
    this.search.className = "ss-search"
    this.search.placeholder = "Search…"
    this.search.autocomplete = "off"
    this.search.setAttribute("role", "combobox")
    this.search.setAttribute("aria-autocomplete", "list")
    this.search.setAttribute("aria-expanded", "false")
    this.search.setAttribute("aria-controls", `${this.id}-listbox`)
    searchWrap.append(this.search)

    this.list = document.createElement("div")
    this.list.className = "ss-options"
    this.list.id = `${this.id}-listbox`
    this.list.setAttribute("role", "listbox")
    if (this.multiple) this.list.setAttribute("aria-multiselectable", "true")

    this.emptyNote = document.createElement("div")
    this.emptyNote.className = "ss-empty"
    this.emptyNote.textContent = "No matching options"
    this.emptyNote.hidden = true

    this.menu.append(searchWrap, this.list, this.emptyNote)
    this.wrap.append(this.control, this.menu)
    this.select.after(this.wrap)
    this.select.classList.add("ss-native")
    // the replacement is the accessible control; the native element must not
    // be reached a second time by Tab or announced twice by a screen reader
    this.nativeTabIndex = this.select.getAttribute("tabindex")
    this.nativeAriaHidden = this.select.getAttribute("aria-hidden")
    this.select.tabIndex = -1
    this.select.setAttribute("aria-hidden", "true")
    this.nameFromLabel()
  }

  /* The field's <label for> points at the native select, which is now hidden,
     so its text has to be carried over by hand: onto the trigger (together
     with its own content, i.e. the current value) and onto the search box. */
  nameFromLabel() {
    this.label = this.findLabel()
    if (!this.label) {
      this.search.setAttribute("aria-label", "Search options")
      return
    }
    if (!this.label.id) this.label.id = `${this.id}-label`
    this.control.setAttribute("aria-labelledby", `${this.label.id} ${this.control.id}`)
    const text = this.label.textContent.trim().replace(/[\s:*]+$/, "")
    this.search.setAttribute("aria-label", text ? `Search ${text} options` : "Search options")
  }

  findLabel() {
    if (this.select.id) {
      const label = document.querySelector(`label[for="${CSS.escape(this.select.id)}"]`)
      if (label) return label
    }
    return this.select.closest("label")
  }

  on(target, type, handler) {
    target.addEventListener(type, handler, { signal: this.listeners.signal })
  }

  bind() {
    this.onDocPointerDown = (event) => {
      if (!this.wrap.contains(event.target)) this.close()
    }

    this.on(this.control, "click", (event) => {
      const remove = event.target.closest(".ss-chip-x")
      if (remove) {
        event.preventDefault()
        this.unselectValue(remove.dataset.value)
        return
      }
      this.toggle()
    })

    this.on(this.control, "keydown", (event) => {
      if (event.key === "Enter" || event.key === " " || event.key === "ArrowDown" || event.key === "ArrowUp") {
        event.preventDefault()
        this.open()
      } else if (event.key === "Escape") {
        this.close()
      } else if (event.key === "Backspace" && this.multiple) {
        this.removeLastChip()
      } else if (event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) {
        // start typing straight away: open and seed the search box
        event.preventDefault()
        this.open()
        this.search.value = event.key
        this.renderList()
      }
    })

    // the search box is internal UI: its native input/change events must not
    // leak into the surrounding <form>, where an autosave listener would save a
    // junk revision for every abandoned search
    this.on(this.search, "change", (event) => event.stopPropagation())
    this.on(this.search, "input", (event) => {
      event.stopPropagation()
      this.renderList()
    })
    this.on(this.search, "keydown", (event) => {
      if (event.key === "ArrowDown") {
        event.preventDefault()
        this.moveActive(1)
      } else if (event.key === "ArrowUp") {
        event.preventDefault()
        this.moveActive(-1)
      } else if (event.key === "Enter") {
        event.preventDefault()
        if (this.activeIndex >= 0) this.pick(this.visible[this.activeIndex])
      } else if (event.key === "Escape") {
        event.preventDefault()
        event.stopPropagation()
        this.close()
        this.control.focus()
      } else if (event.key === "Tab") {
        this.close()
      } else if (event.key === "Backspace" && this.multiple && this.search.value === "") {
        this.removeLastChip()
      }
    })

    // keep focus in the search box while clicking options — but only over
    // option rows: in Firefox a mousedown on the list's own scrollbar targets
    // .ss-options and is cancelable, so a blanket preventDefault would make
    // the scrollbar thumb undraggable
    this.on(this.list, "mousedown", (event) => {
      if (event.target.closest(".ss-option")) event.preventDefault()
    })
    this.on(this.list, "mouseup", () => {
      if (this.isOpen) this.search.focus()
    })
    this.on(this.list, "click", (event) => {
      const row = event.target.closest(".ss-option")
      if (!row) return
      this.pick(this.options[Number(row.dataset.index)])
    })
    this.on(this.list, "mousemove", (event) => {
      const row = event.target.closest(".ss-option")
      if (!row) return
      const option = this.options[Number(row.dataset.index)]
      if (option.visibleIndex >= 0 && option.visibleIndex !== this.activeIndex) {
        this.setActive(option.visibleIndex, { scroll: false })
      }
    })

    // A required select left empty blocks submission. The browser would focus
    // the hidden native element and point its bubble at a 1px box, so cancel
    // that and show the message under the replacement instead, focusing it
    // when it is the form's first problem, as the browser would.
    this.on(this.select, "invalid", (event) => {
      event.preventDefault()
      this.showInvalid()
      const form = this.select.form
      const first = form
        ? Array.from(form.elements).find((el) => el.willValidate && !el.validity.valid)
        : this.select
      // deferred: the browser focuses the first control whose invalid event
      // was NOT cancelled after all the events have fired
      if (first === this.select) setTimeout(() => this.control.focus(), 0)
    })
    // anything that still focuses the native element lands on the replacement
    this.on(this.select, "focus", () => this.control.focus())

    // outside changes: code that sets select.value and dispatches "change"
    // (our own picks arrive here too, which is harmless)
    this.on(this.select, "change", () => this.refresh())
    if (this.select.form) {
      // "reset" fires before the form restores its defaults
      this.on(this.select.form, "reset", () => {
        setTimeout(() => {
          this.clearInvalid()
          this.refresh()
        }, 0)
      })
    }
    // a form can disable the field, or swap its options, after enhancement;
    // subtree catches <optgroup disabled> and <option disabled> as well
    this.observer = new MutationObserver(() => this.refresh({ rebuild: true }))
    this.observer.observe(this.select, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["disabled"],
    })

    // clicking the field's <label> focuses the (hidden) native select's
    // replacement instead of doing nothing
    if (this.label) {
      this.on(this.label, "click", (event) => {
        // a <label> that WRAPS the field is an ancestor of the replacement UI
        // too, so every option click bubbles here; without this guard the
        // handler yanks focus off the search box after each pick and typing
        // in a multiple select stops working after the first character
        if (this.wrap.contains(event.target)) return
        event.preventDefault()
        this.control.focus()
      })
    }
  }

  /* --- native <select> access ------------------------------------------ */

  readOptions() {
    const items = []
    const walk = (parent, group) => {
      for (const child of parent.children) {
        if (child.tagName === "OPTGROUP") {
          walk(child, child.label)
        } else if (child.tagName === "OPTION") {
          items.push({
            el: child,
            value: child.value,
            label: this.displayLabel(child),
            selected: child.selected,
            // :disabled also covers an option inside <optgroup disabled>
            disabled: child.matches(":disabled"),
            group: group || null,
          })
        }
      }
    }
    walk(this.select, null)
    return items
  }

  displayLabel(option) {
    const text = option.textContent.trim()
    // Django renders optional fields' empty choice as "---------"
    if (option.value === "" && (/^-+$/.test(text) || text === "")) return "(none)"
    return text
  }

  selectedOptions() {
    return this.readOptions().filter((o) => o.selected && o.value !== "")
  }

  dispatchChange() {
    this.select.dispatchEvent(new Event("input", { bubbles: true }))
    this.select.dispatchEvent(new Event("change", { bubbles: true }))
  }

  isDisabled() {
    // :disabled, not .disabled: a <fieldset disabled> ancestor counts too
    return this.select.matches(":disabled")
  }

  /* Re-read the native select after a change made outside the widget. With
     rebuild, the open list is rebuilt too (options added, removed or
     disabled); otherwise only the selected marks are synced. */
  refresh({ rebuild = false } = {}) {
    this.renderValue()
    if (!this.isOpen) return
    if (this.isDisabled()) {
      this.close()
    } else if (rebuild) {
      this.buildList()
      this.renderList()
    } else {
      for (const option of this.options) this.syncRowSelected(option)
    }
  }

  /* --- validation -------------------------------------------------------- */

  showInvalid() {
    if (!this.error) {
      // .invalid-feedback is the form-error block from crystalline.css
      this.error = document.createElement("div")
      this.error.className = "invalid-feedback ss-error"
      this.error.id = `${this.id}-error`
      // after the wrapper, not inside it: .ss-menu is positioned against the
      // wrapper's height and would open below the message
      this.wrap.after(this.error)
    }
    this.error.textContent = this.select.validationMessage
    this.control.classList.add("ss-invalid")
    for (const node of [this.control, this.search]) {
      node.setAttribute("aria-invalid", "true")
      node.setAttribute("aria-describedby", this.error.id)
    }
  }

  clearInvalid() {
    if (!this.error) return
    this.error.remove()
    this.error = null
    this.control.classList.remove("ss-invalid")
    for (const node of [this.control, this.search]) {
      node.removeAttribute("aria-invalid")
      node.removeAttribute("aria-describedby")
    }
  }

  /* --- rendering -------------------------------------------------------- */

  renderValue() {
    this.values.textContent = ""
    // a fixed value clears the message; an emptied one keeps it until submit
    if (this.error && this.select.validity.valid) this.clearInvalid()
    const disabled = this.isDisabled()
    this.control.classList.toggle("ss-disabled", disabled)
    // a form can disable the field after enhancement (e.g. an editor lock)
    if (disabled) {
      this.control.setAttribute("aria-disabled", "true")
      this.control.removeAttribute("tabindex")
    } else {
      this.control.removeAttribute("aria-disabled")
      this.control.tabIndex = 0
    }

    if (this.multiple) {
      const selected = this.selectedOptions()
      if (!selected.length) {
        this.values.append(this.placeholderNode())
        return
      }
      for (const option of selected) {
        const chip = document.createElement("span")
        chip.className = "ss-chip"
        chip.append(option.label)
        const x = document.createElement("button")
        x.type = "button"
        x.className = "ss-chip-x"
        x.dataset.value = option.value
        x.setAttribute("aria-label", `Remove ${option.label}`)
        x.tabIndex = -1
        x.innerHTML =
          '<svg width="10" height="10" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M2 2l8 8M10 2l-8 8"/></svg>'
        chip.append(x)
        this.values.append(chip)
      }
    } else {
      const selected = this.readOptions().find((o) => o.selected)
      if (!selected || selected.value === "") {
        this.values.append(this.placeholderNode())
      } else {
        const value = document.createElement("span")
        value.className = "ss-value"
        value.textContent = selected.label
        this.values.append(value)
      }
    }
  }

  placeholderNode() {
    const span = document.createElement("span")
    span.className = "ss-placeholder"
    span.textContent = this.placeholder
    return span
  }

  /* Builds every row node once per open; renderList() then only toggles
     visibility. Rebuilding (and re-parsing an SVG) per keystroke makes a
     thousand-option select visibly lag while typing. */
  buildList() {
    this.options = this.readOptions()
    this.headings = []
    this.list.textContent = ""
    this.activeRow = null

    let lastGroup = null
    let heading = null
    this.options.forEach((option, index) => {
      if (option.group && option.group !== lastGroup) {
        heading = document.createElement("div")
        heading.className = "ss-group"
        heading.textContent = option.group
        this.headings.push(heading)
        this.list.append(heading)
      }
      lastGroup = option.group
      option.heading = option.group ? heading : null
      option.searchText = option.label.toLowerCase()
      option.groupText = (option.group || "").toLowerCase()

      const row = document.createElement("div")
      row.className = "ss-option"
      row.id = `${this.id}-opt-${index}`
      row.dataset.index = index
      row.setAttribute("role", "option")
      if (option.disabled) row.classList.add("disabled")

      const check = document.createElement("span")
      check.className = "ss-check"
      check.append(CHECK_TEMPLATE.content.cloneNode(true))
      const text = document.createElement("span")
      text.className = "ss-option-label"
      text.textContent = option.label

      row.append(check, text)
      option.row = row
      this.syncRowSelected(option)
      this.list.append(row)
    })
  }

  renderList() {
    const query = this.search.value.trim().toLowerCase()

    this.visible = []
    const visibleHeadings = new Set()
    for (const option of this.options) {
      const match =
        !query || option.searchText.includes(query) || option.groupText.includes(query)
      option.row.hidden = !match
      option.visibleIndex = match ? this.visible.length : -1
      if (match) {
        this.visible.push(option)
        if (option.heading) visibleHeadings.add(option.heading)
      }
    }
    for (const heading of this.headings) {
      heading.hidden = !visibleHeadings.has(heading)
    }

    this.emptyNote.hidden = this.visible.length > 0

    // default highlight: the selected option when just opened, else the first
    // selectable one
    let active = this.visible.findIndex((o) => !o.disabled && o.el.selected)
    if (active < 0 || query) active = this.visible.findIndex((o) => !o.disabled)
    this.setActive(active)
  }

  syncRowSelected(option) {
    const selected = option.el.selected
    option.row.classList.toggle("selected", selected)
    option.row.setAttribute("aria-selected", selected ? "true" : "false")
  }

  setActive(index, { scroll = true } = {}) {
    this.activeIndex = index
    if (this.activeRow) this.activeRow.classList.remove("active")
    const option = index >= 0 ? this.visible[index] : null
    this.activeRow = option ? option.row : null
    if (this.activeRow) {
      this.activeRow.classList.add("active")
      // on the search box, not the control: while the popup is open the search
      // box holds focus, and aria-activedescendant is only honoured there
      this.search.setAttribute("aria-activedescendant", this.activeRow.id)
      if (scroll) this.activeRow.scrollIntoView({ block: "nearest" })
    } else {
      this.search.removeAttribute("aria-activedescendant")
    }
  }

  moveActive(delta) {
    if (!this.visible.length) return
    let index = this.activeIndex
    for (let i = 0; i < this.visible.length; i++) {
      index = (index + delta + this.visible.length) % this.visible.length
      if (!this.visible[index].disabled) break
    }
    this.setActive(index)
  }

  /* --- selection -------------------------------------------------------- */

  pick(option) {
    if (!option || option.disabled) return
    if (this.multiple) {
      option.el.selected = !option.el.selected
      this.dispatchChange()
      this.renderValue()
      this.syncRowSelected(option)
      this.search.value = ""
      this.renderList()
      this.search.focus()
    } else {
      // re-picking the current value is not a change, as on a native select
      const changed = !option.el.selected
      option.el.selected = true
      if (changed) this.dispatchChange()
      this.renderValue()
      this.close()
      this.control.focus()
    }
  }

  unselectValue(value) {
    const option = this.readOptions().find((o) => o.value === value && o.selected)
    if (!option) return
    option.el.selected = false
    this.dispatchChange()
    this.renderValue()
    if (this.isOpen) {
      const cached = this.options.find((o) => o.el === option.el)
      if (cached) this.syncRowSelected(cached)
      this.renderList()
    }
  }

  removeLastChip() {
    const selected = this.selectedOptions()
    if (selected.length) this.unselectValue(selected[selected.length - 1].value)
  }

  /* --- open / close ------------------------------------------------------ */

  toggle() {
    this.isOpen ? this.close() : this.open()
  }

  open() {
    if (this.isOpen || this.isDisabled()) return
    this.isOpen = true
    this.menu.hidden = false
    this.wrap.classList.add("open")
    this.control.setAttribute("aria-expanded", "true")
    this.search.setAttribute("aria-expanded", "true")
    this.search.value = ""
    this.buildList()
    this.renderList()

    // drop up when there is not enough room below the control
    this.wrap.classList.remove("ss-above")
    const controlRect = this.control.getBoundingClientRect()
    const menuHeight = this.menu.offsetHeight
    const below = window.innerHeight - controlRect.bottom
    if (below < menuHeight + 8 && controlRect.top > menuHeight + 8) {
      this.wrap.classList.add("ss-above")
    }

    this.search.focus()
    // close() removes this again; the signal is the backstop for a widget
    // destroyed while open
    this.on(document, "pointerdown", this.onDocPointerDown)
  }

  close() {
    if (!this.isOpen) return
    this.isOpen = false
    this.search.value = ""
    this.menu.hidden = true
    this.wrap.classList.remove("open", "ss-above")
    this.control.setAttribute("aria-expanded", "false")
    this.search.setAttribute("aria-expanded", "false")
    this.search.removeAttribute("aria-activedescendant")
    document.removeEventListener("pointerdown", this.onDocPointerDown)
  }
}

// put back an attribute exactly as it was before enhancement, absent included
function restoreAttribute(el, name, value) {
  if (value === null) el.removeAttribute(name)
  else el.setAttribute(name, value)
}
