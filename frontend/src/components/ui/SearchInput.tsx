import { forwardRef, type InputHTMLAttributes } from 'react';
import { Search, X } from 'lucide-react';
import { cn } from '../../lib/cn';
import { Kbd } from './Kbd';

export interface SearchInputProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'onChange' | 'value' | 'type'> {
  value: string;
  onChange: (value: string) => void;
  /** Shows a key hint (e.g. "/") when empty. */
  shortcut?: string;
  label?: string;
}

export const SearchInput = forwardRef<HTMLInputElement, SearchInputProps>(function SearchInput(
  { value, onChange, shortcut, label = 'Search', placeholder = 'Search…', className, ...rest },
  ref
) {
  return (
    <div className={cn('relative flex h-8 min-w-0 items-center', className)}>
      <Search aria-hidden className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-fg-subtle" />
      <input
        ref={ref}
        type="search"
        role="searchbox"
        aria-label={label}
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Escape' && value) {
            e.stopPropagation();
            onChange('');
          }
        }}
        className="h-8 w-full rounded-sm border border-line-strong bg-surface-1 pl-8 pr-8 font-mono text-xs text-fg placeholder:text-fg-subtle transition-colors duration-fast hover:border-fg-subtle focus:border-crimson-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-crimson-fg/40 [&::-webkit-search-cancel-button]:hidden"
        {...rest}
      />
      <span className="absolute right-1.5 flex items-center">
        {value ? (
          <button
            type="button"
            aria-label="Clear search"
            onClick={() => onChange('')}
            className="flex h-5 w-5 items-center justify-center rounded-sm text-fg-subtle hover:bg-surface-3 hover:text-fg"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        ) : (
          shortcut && <Kbd>{shortcut}</Kbd>
        )}
      </span>
    </div>
  );
});
