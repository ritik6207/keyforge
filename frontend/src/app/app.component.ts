import { Component, computed, effect, inject, signal } from '@angular/core';
import { AuthService } from './auth.service';
import { AdminPanelComponent } from './features/admin-panel/admin-panel.component';
import { AuthGateComponent } from './features/auth/auth-gate.component';
import { JwtToolsComponent } from './features/jwt-tools/jwt-tools.component';
import { KeyGeneratorComponent } from './features/key-generator/key-generator.component';
import { PqcWorkbenchComponent } from './features/pqc-workbench/pqc-workbench.component';
import { StrengthCheckerComponent } from './features/strength-checker/strength-checker.component';
import { TokenBuilderComponent } from './features/token-builder/token-builder.component';
import { AppTab } from './key.models';
import { WorkbenchService } from './workbench.service';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [
    AuthGateComponent,
    KeyGeneratorComponent,
    JwtToolsComponent,
    TokenBuilderComponent,
    StrengthCheckerComponent,
    PqcWorkbenchComponent,
    AdminPanelComponent,
  ],
  templateUrl: './app.component.html',
})
export class AppComponent {
  readonly auth = inject(AuthService);
  readonly workbench = inject(WorkbenchService);

  readonly visibleTabs = computed<{ id: AppTab; label: string }[]>(() => {
    if (!this.auth.isAuthenticated()) return [];
    const tabs: { id: AppTab; label: string }[] = [];
    if (
      this.auth.hasPermission('SYMMETRIC_KEY') ||
      this.auth.hasPermission('BATCH_KEY_GENERATION') ||
      this.auth.hasPermission('ASYMMETRIC_KEYPAIR')
    ) {
      tabs.push({ id: 'generator', label: 'Key Generator' });
    }
    if (this.auth.hasPermission('JWT_DECODER_VERIFIER')) {
      tabs.push({ id: 'jwt', label: 'JWT Decoder & Verifier' });
    }
    if (this.auth.hasPermission('TEST_TOKEN_BUILDER')) {
      tabs.push({ id: 'builder', label: 'Test Token Builder' });
    }
    if (this.auth.hasPermission('STRENGTH_CHECKER')) {
      tabs.push({ id: 'checker', label: 'Strength Checker' });
    }
    if (this.auth.hasPermission('POST_QUANTUM_CRYPTO')) {
      tabs.push({ id: 'pqc', label: 'Post-Quantum' });
    }
    if (this.auth.isAdmin()) {
      tabs.push({ id: 'admin', label: 'Admin Panel' });
    }
    return tabs;
  });

  readonly activeTab = computed<AppTab | null>(() => {
    const allowed = this.visibleTabs();
    if (allowed.length === 0) return null;
    const current = this.workbench.activeTab();
    return allowed.some(t => t.id === current) ? current : allowed[0].id;
  });

  readonly dark = signal(window.matchMedia('(prefers-color-scheme: dark)').matches);

  constructor() {
    this.applyTheme();
    this.auth.restoreSession();
    effect(
      () => {
        const resolved = this.activeTab();
        if (resolved && resolved !== this.workbench.activeTab()) {
          this.workbench.activeTab.set(resolved);
        }
      },
      { allowSignalWrites: true },
    );
  }

  logout(): void {
    this.auth.logout();
    this.workbench.latestSymmetricKey.set(null);
    this.workbench.latestKeyPair.set(null);
    this.workbench.activeTab.set('generator');
    this.workbench.notify('Signed out');
  }

  toggleTheme(): void {
    this.dark.update(value => !value);
    this.applyTheme();
  }

  private applyTheme(): void {
    document.documentElement.dataset['theme'] = this.dark() ? 'dark' : 'light';
  }
}
