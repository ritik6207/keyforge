import { Component, computed, inject, input, output } from '@angular/core';
import {
  AsymmetricAlgorithm,
  KeyMode,
  KeyType,
  SNIPPET_LANGUAGES,
  SnippetLanguage,
} from '../../key.models';
import { buildCodeSnippet } from '../../snippets';
import { WorkbenchService } from '../../workbench.service';

@Component({
  selector: 'app-code-snippets',
  standalone: true,
  templateUrl: './code-snippets.component.html',
})
export class CodeSnippetsComponent {
  private readonly workbench = inject(WorkbenchService);

  readonly mode = input<KeyMode>('symmetric');
  readonly bits = input<number>(256);
  readonly keyType = input<KeyType>('ALPHANUMERIC');
  readonly asymmetricAlgorithm = input<AsymmetricAlgorithm>('RS256');
  readonly language = input<SnippetLanguage>('java');

  readonly languageChange = output<SnippetLanguage>();
  readonly languages = SNIPPET_LANGUAGES;

  readonly snippet = computed(() =>
    buildCodeSnippet({
      language: this.language(),
      mode: this.mode(),
      bits: this.bits(),
      keyType: this.keyType(),
      asymmetricAlgorithm: this.asymmetricAlgorithm(),
    }),
  );

  copySnippet(): void {
    void this.workbench.copyText(this.snippet(), 'Snippet copied to clipboard');
  }
}
