import { Component, input, output } from '@angular/core';

@Component({
  selector: 'app-eye-toggle',
  standalone: true,
  template: `
    <button
      type="button"
      class="eye-btn"
      [attr.aria-label]="visible() ? hideLabel() : showLabel()"
      [attr.title]="visible() ? hideLabel() : showLabel()"
      [attr.aria-pressed]="visible()"
      (click)="toggled.emit()">
      @if (visible()) {
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"
          stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M17.94 17.94A10.94 10.94 0 0 1 12 20c-7 0-11-8-11-8a21.8 21.8 0 0 1 5.06-6.94" />
          <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a21.8 21.8 0 0 1-2.16 3.19" />
          <path d="M14.12 14.12a3 3 0 1 1-4.24-4.24" />
          <line x1="1" y1="1" x2="23" y2="23" />
        </svg>
      } @else {
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"
          stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
          <circle cx="12" cy="12" r="3" />
        </svg>
      }
    </button>
  `,
})
export class EyeToggleComponent {
  readonly visible = input<boolean>(false);
  readonly showLabel = input<string>('Show password');
  readonly hideLabel = input<string>('Hide password');
  readonly toggled = output<void>();
}
