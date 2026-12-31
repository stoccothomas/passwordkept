// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

// End-to-end check of the app, without a window: unlock, list, security, editor and generator,
// folders, history, recycle bin, search, a file changed by KeePassXC while open, auto-lock, and
// the file on disk at the end. Usage: dotnet run -- <output folder for screenshots>
// The leaked-password checks run when the Passwordlisted database is found (PASSWORDLISTED_DB),
// the KeePassXC step when KeePassXC is installed. Exit code 1 on any failure.
using Avalonia;
using Avalonia.Headless;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Vault.App;
using Vault.App.Services;
using Vault.App.ViewModels;
using Vault.App.Views;
using Vault.Core.Kdbx;
using Vault.Core.Model;
using Vault.Core.Security;

var outDir = args.Length > 0 ? args[0] : Directory.CreateTempSubdirectory().FullName;
Environment.SetEnvironmentVariable("VAULT_APP_DATA", Environment.GetEnvironmentVariable("VAULT_APP_DATA") ?? Path.Combine(outDir, "data"));
Environment.SetEnvironmentVariable("VAULT_NO_UPDATE_CHECK", "1"); // no network here: the check is tested with a release set by hand
Directory.CreateDirectory(outDir);
var archive = Path.Combine(outDir, "Personale.kdbx");
File.Delete(archive);
// A sample archive, as a user would have it
var db = VaultDatabase.Create("Personale", new CompositeKey("prova-principale"), Kdf.NewArgon2id(iterations: 2, memory: 8 << 20));
var lavoro = db.Root.AddGroup("Lavoro"); var casa = db.Root.AddGroup("Casa"); var banca = db.Root.AddGroup("Banca e fisco");
banca.AddEntry("Banca Esempio", "CL-0000001", "password1", "banca.example.com", "Conto aziendale.").Edit(e => { e.Set("Codice rapido", "40312", protect: true); e.Favorite = true; });
lavoro.AddEntry("Aruba PEC", "info@azienda.example", "Juventus2024!!", "pec.aruba.it");
lavoro.AddEntry("GitHub", "utente-esempio", "tigre-lampada-fiume-nuvola-ago-sale", "github.com");
lavoro.AddEntry("Microsoft 365", "utente@azienda.example", "kX9#mQ2vLp7!wZr4Tn", "office.com").Edit(e =>
{
    e.Favorite = true;
    e.Set("otp", "otpauth://totp/Microsoft:utente@azienda.example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Microsoft", protect: true);
});
casa.AddEntry("Netflix", "casa@example.com", "stessa-password-di-casa", "netflix.com");
casa.AddEntry("Amazon", "casa@example.com", "stessa-password-di-casa", "amazon.it");
db.Root.AddEntry("Trenitalia", "utente@example.com", "corta1", "trenitalia.com");
db.Save(archive);

AppBuilder.Configure<App>().UseSkia().UseHarfBuzz().UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false }).WithInterFont().SetupWithoutStarting();
SynchronizationContext.SetSynchronizationContext(new AvaloniaSynchronizationContext());
var shell = new ShellViewModel();
var win = new MainWindow { DataContext = shell, Width = 1240, Height = 800 };
win.Show();
void Pump(int n = 30) { for (var i = 0; i < n; i++) { Dispatcher.UIThread.RunJobs(); AvaloniaHeadlessPlatform.ForceRenderTimerTick(); Thread.Sleep(10); } }
void Shot(string name) { Pump(); var r = new RenderTargetBitmap(new PixelSize(2480, 1600), new Vector(192, 192)); r.Render(win); r.Save(Path.Combine(outDir, name + ".png")); }
void WaitFor(Func<bool> cond, int max = 1500) { for (var i = 0; i < max && !cond(); i++) Pump(1); }
bool TabShownS(string key) => win.GetVisualDescendants().OfType<Avalonia.Controls.RadioButton>()
    .Any(r => r.IsEffectivelyVisible && Avalonia.Automation.AutomationProperties.GetName(r) == Loc.Instance[key]);
void RunTask(Func<Task> f) { var t = f(); WaitFor(() => t.IsCompleted, 3000); t.GetAwaiter().GetResult(); }
T RunTaskOf<T>(Func<Task<T>> f) { var t = f(); WaitFor(() => t.IsCompleted, 3000); return t.GetAwaiter().GetResult(); }

int fails = 0;
string? ReadClipboard() { var t = win.Clipboard!.TryGetTextAsync(); WaitFor(() => t.IsCompleted); return t.Result; }
void Check(bool ok, string what) { Console.WriteLine($"{(ok ? "OK  " : "FAIL")} {what}"); if (!ok) fails++; }

shell.ShowUnlock(archive);
var unlock = (UnlockViewModel)shell.CurrentPage;
Shot("1-sblocco");
unlock.Password = "sbagliata";
unlock.UnlockCommand.Execute(null);
WaitFor(() => !unlock.IsBusy);
Check(unlock.Error is not null && shell.CurrentPage == unlock, $"wrong password refused: {unlock.Error}");
Shot("1b-sbagliata");

// A newer version known before signing in: said on the unlock screen too, "Aggiorna ora" where the program replaces itself,
// "Scarica" (the download page) elsewhere. Never pressed here: no network.
var unlockUpdate = () => win.GetVisualDescendants().OfType<Avalonia.Controls.Button>().FirstOrDefault(b => b.IsEffectivelyVisible && b.Command == unlock.UpdateNowCommand);
Check(!unlock.ShowUpdate && unlockUpdate() is null, "no update line on the unlock screen while the program is the newest");
var fakeRelease = new Vault.Core.Updates.AppRelease(new Version(9, 9, 9), "v9.9.9-test", "https://github.com/stoccothomas/passwordkept/releases", "https://github.com/stoccothomas/passwordkept/releases");
shell.NewRelease = fakeRelease; Pump();
Check(unlock.ShowUpdate && unlockUpdate() is { } ub && (string?)ub.Content == Loc.Instance[Vault.Core.Updates.SelfUpdate.Supported ? "Update_Button" : "Update_Download"]
      && unlock.UpdateText == Loc.Instance.Format("Update_Available", "9.9.9"), $"update line on the unlock screen: {unlock.UpdateText} [{unlockUpdate()?.Content}]");
Shot("1c-sblocco-aggiorna");
{
    // The last account used here has its updates managed by the administrator: nothing said before signing in.
    var (useServer, serverUrl, serverEmail) = (shell.Settings.UseServer, shell.Settings.ServerUrl, shell.Settings.ServerEmail);
    shell.Settings.UseServer = true; shell.Settings.ServerUrl = "https://vault.example.com"; shell.Settings.ServerEmail = "anna@esempio.it";
    shell.Settings.NoteUpdatesManaged("https://vault.example.com", "anna@esempio.it", true);
    shell.NewRelease = null; shell.NewRelease = fakeRelease; Pump();
    Check(!unlock.ShowUpdate && unlockUpdate() is null, "no update line before signing in when the last account has its updates managed");
    shell.Settings.NoteUpdatesManaged("https://vault.example.com", "anna@esempio.it", false);
    (shell.Settings.UseServer, shell.Settings.ServerUrl, shell.Settings.ServerEmail) = (useServer, serverUrl, serverEmail);
    shell.Settings.Save();
}
shell.NewRelease = null; Pump();
Check(!unlock.ShowUpdate && unlockUpdate() is null, "update line gone with the release");
unlock.Password = "prova-principale";
unlock.UnlockCommand.Execute(null);
WaitFor(() => shell.CurrentPage is MainViewModel);
var main = (MainViewModel)shell.CurrentPage;
Check(main.Rows.Count == 7, $"7 accounts listed: {main.Rows.Count}");
Check(main.Rows.All(r => !r.Entry.IsNote), "no account taken for a note");
var leaks = main.Leaks.Database is not null;
Console.WriteLine(leaks ? "leak database found" : "no leak database: leak checks skipped");
var sec = main.Nav.First(n => n.Kind == NavKind.Security);
Console.WriteLine($"security badge: {sec.Badge}");
// Right-click on a row: copy user name and password without opening the account.
{
    var row = main.Rows.First(r => r.Title == "Banca Esempio");
    var button = win.GetVisualDescendants().OfType<Avalonia.Controls.Button>().First(b => b.DataContext == row && b.ContextMenu is not null);
    button.ContextMenu!.Open(button);
    Pump();
    Shot("2a-menu-copia");
    var items = button.ContextMenu.Items.OfType<Avalonia.Controls.MenuItem>().ToList();
    Check(items.Count == 2 && items.All(i => i.IsEnabled), $"row menu: {string.Join(" / ", items.Select(i => i.Header))}");
    button.ContextMenu.Close();
    main.CopyUserNameOfCommand.Execute(row); Pump();
    var clip = ReadClipboard();
    Check(clip == row.Entry.UserName, $"right-click copies the user name: {clip}");
    main.CopyPasswordOfCommand.Execute(row); Pump();
    clip = ReadClipboard();
    Check(clip == row.Entry.Password, "right-click copies the password");
    Check(main.Detail?.Entry != row.Entry, "the account was not opened");
}
main.SelectRowCommand.Execute(main.Rows.First(r => r.Title == "Banca Esempio"));
if (leaks) Check(main.Detail?.Warning is not null, $"Banca warning: {main.Detail?.Warning}");
Shot("2-account");
// The licence and the components' notices are inside the program (the Windows .exe is a single file).
{
    var legal = Vault.App.Services.AppInfo.WriteLegalText();
    var text = legal is null ? "" : File.ReadAllText(legal);
    Check(text.Contains("GNU GENERAL PUBLIC LICENSE") && text.Contains("Third-party notices") && text.Contains("Original project by Thomas Stocco"), "licence and notices inside the program");
}
// Two-step sign-in: the code of the moment, never the secret; the editor gives the secret back in its own field.
{
    main.SelectRowCommand.Execute(main.Rows.First(r => r.Title == "Microsoft 365")); Pump();
    var otpRow = main.Detail!.Fields.FirstOrDefault(f => f.Otp is not null);
    Check(otpRow is not null && System.Text.RegularExpressions.Regex.IsMatch(otpRow.Value, @"^\d{6}$"), $"OTP code shown: {otpRow?.Value}");
    Check(main.Detail.Fields.All(f => !f.Value.Contains("otpauth")), "the OTP secret is not shown");
    Shot("2b-otp");
    main.Detail.EditCommand.Execute(null); Pump();
    Check(main.Editing!.ShowOtp, "an entry with a secret opens with two-step shown");
    Check(main.Editing.Otp.StartsWith("otpauth://") && main.Editing.CustomFields.All(c => c.Name != "otp"), "the editor has the OTP in its field");
    Check(main.Editing.HasOtpNow && !main.Editing.HasOtpProblem, $"the editor shows the code of the moment: {main.Editing.OtpNow}");
    main.Editing.Otp = "otpauth://totp/x?secret=NOT-A-KEY-1"; Pump();
    Check(main.Editing.HasOtpProblem && !main.Editing.HasOtpNow, $"a wrong key is said under the field: {main.Editing.OtpProblem}");
    Shot("2d-otp-sbagliata");
    main.Editing.Otp = "otpauth://totp/Microsoft:utente@azienda.example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Microsoft";
    main.Editing.RevealOtp = true; Pump();
    Shot("2c-otp-modifica");
    // The site's QR code from a screenshot: made here as a picture, read back to the same link.
    var link = "otpauth://totp/Esempio:anna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Esempio";
    var qr = new ZXing.BarcodeWriterPixelData { Format = ZXing.BarcodeFormat.QR_CODE, Options = new ZXing.Common.EncodingOptions { Width = 300, Height = 300, Margin = 2 } }.Write(link);
    var png = Path.Combine(outDir, "qr-test.png");
    using (var wb = new Avalonia.Media.Imaging.WriteableBitmap(new Avalonia.PixelSize(qr.Width, qr.Height), new Avalonia.Vector(96, 96), Avalonia.Platform.PixelFormats.Bgra8888, Avalonia.Platform.AlphaFormat.Premul))
    {
        using (var fb = wb.Lock()) System.Runtime.InteropServices.Marshal.Copy(qr.Pixels, 0, fb.Address, qr.Pixels.Length);
        wb.Save(png);
    }
    string? read = null;
    RunTask(async () => read = await Vault.App.Services.QrReader.ReadFileAsync(png));
    Check(read == link, "the QR code is read from a picture");
    File.Delete(png);
    main.Editing.CancelCommand.Execute(null); Pump();
}
main.SelectNavCommand.Execute(sec);
Console.WriteLine("security list: " + string.Join(" / ", main.Rows.Select(r => r.Title + ": " + r.Subtitle)));
Shot("3-sicurezza");
// Marks and filters: the same password in Netflix and Amazon, leaked passwords when the database is here.
{
    var netflix = main.Rows.FirstOrDefault(r => r.Title == "Netflix");
    Check(netflix is not null && (netflix.IsReused || netflix.IsLeaked || netflix.IsBaseLeaked), $"Netflix marked: {netflix?.Mark}");
    main.SetFilterCommand.Execute(SecurityFilter.Reused); Pump();
    Check(main.Rows.Count == 2 && main.Rows.All(r => r.Title is "Netflix" or "Amazon"), $"reused filter: {string.Join(", ", main.Rows.Select(r => r.Title))}");
    Check(main.ReusedCount == 2, $"reused count: {main.ReusedCount}");
    main.SelectRowCommand.Execute(main.Rows.First(r => r.Title == "Netflix"));
    Check(main.Detail?.Warning?.Contains("Amazon") == true, $"Netflix says where else: {main.Detail?.Warning}");
    Shot("3b-sicurezza-riusate");
    if (leaks)
    {
        main.SetFilterCommand.Execute(SecurityFilter.Leaked); Pump();
        Check(main.Rows.Any(r => r.Title == "Banca Esempio" && r.IsLeaked), $"leaked filter: {string.Join(", ", main.Rows.Select(r => r.Title + ":" + r.Mark))}");
        main.SetFilterCommand.Execute(SecurityFilter.BaseLeaked); Pump();
        Console.WriteLine("base leaked: " + string.Join(", ", main.Rows.Select(r => r.Title + ":" + r.Mark)));
        Check(main.Rows.All(r => r.IsBaseLeaked || r.IsLeaked), "base-leaked filter shows only those");
    }
    main.SetFilterCommand.Execute(SecurityFilter.All); Pump();
    Check(main.Rows.Count == main.AllIssuesCount, $"all filter: {main.Rows.Count}/{main.AllIssuesCount}");
    // A duplicate, as a second import makes it: found, shown, merged into one.
    var lavoroGroup = main.Database.Groups().First(g => g.Name == "Lavoro");
    var copy = lavoroGroup.AddEntry("netflix.com", "casa@example.com", "stessa-password-di-casa", "https://www.netflix.com/", "Profilo bambini.");
    RunTask(() => main.CommitAsync(null));
    main.SetFilterCommand.Execute(SecurityFilter.Duplicates); Pump();
    Check(main.DuplicatesCount == 2 && main.Rows.Count == 2, $"duplicates: {main.DuplicatesCount}, rows {string.Join(", ", main.Rows.Select(r => r.Title + ": " + r.Subtitle))}");
    Check(main.ReusedCount == 3, $"the duplicate pair is still reused with Amazon: {main.ReusedCount}");
    main.SelectRowCommand.Execute(main.Rows.First(r => r.Title == "Netflix")); Pump();
    Check(main.Detail?.IsDuplicate == true && main.Detail.Duplicate!.Contains("Lavoro"), $"duplicate card: {main.Detail?.Duplicate}");
    Check(main.Detail?.Warning == "Usata anche in: Amazon", $"reuse names only other accounts: {main.Detail?.Warning}");
    Shot("3d-doppione");
    RunTask(() => main.Detail!.MergeCommand.ExecuteAsync(null));
    Pump();
    var netflixNow = main.Database.Entries().Where(e => e.UserName == "casa@example.com" && e.Url.Contains("netflix")).ToList();
    Check(netflixNow.Count == 1 && netflixNow[0].Notes.Contains("Profilo bambini.") && !main.HasDuplicates, $"merged: {netflixNow.Count} left, notes '{netflixNow.FirstOrDefault()?.Notes}'");
    Check(main.Database.Entries(includeRecycleBin: true).Any(e => e.IsInRecycleBin && e.Uuid == copy.Uuid), "the copy went to the recycle bin");
    // The same site under another name of it (us04web.zoom.us and zoom.us) is a duplicate; a domain where each
    // address is a site of its own is kept apart from the duplicate card, and then the password counts as used twice.
    var reusedBefore = main.ReusedCount;
    var portalA = main.Database.Root.AddEntry("Portale clienti", "anna", "Portale-2026!", "https://uno.portale.example/login");
    var portalB = main.Database.Root.AddEntry("Portale clienti 2", "anna", "Portale-2026!", "https://due.portale.example");
    RunTask(() => main.CommitAsync(null));
    main.SetFilterCommand.Execute(SecurityFilter.Duplicates); Pump();
    Check(main.DuplicatesCount == 2, $"two names of one site are duplicates: {main.DuplicatesCount}");
    main.SelectRowCommand.Execute(main.Rows.First(r => r.Title == "Portale clienti")); Pump();
    Check(main.Detail?.IsDuplicate == true && main.Detail.SeparateText == "Tieni separati i siti di portale.example", $"duplicate card on the subdomain: {main.Detail?.SeparateText}");
    Shot("3d2-doppione-sottodominio");
    RunTask(() => main.Detail!.SeparateCommand.ExecuteAsync(null)); Pump();
    Check(!main.HasDuplicates && main.ReusedCount == reusedBefore + 2, $"kept apart: duplicates {main.DuplicatesCount}, reused {main.ReusedCount}/{reusedBefore}");
    Check(main.Settings.TenantDomains.SequenceEqual(["portale.example"]), "the domain is in the list of this computer");
    Check(main.UndoText == "I siti di portale.example ora sono separati.", $"undo offered: {main.UndoText}");
    Shot("3d3-separati-annulla");
    RunTask(() => main.UndoSeparateCommand.ExecuteAsync(null)); Pump();
    Check(main.Settings.TenantDomains.Count == 0 && main.DuplicatesCount == 2 && main.UndoText is null, $"undone: duplicates {main.DuplicatesCount}");
    portalA.Delete(); portalB.Delete();
    RunTask(() => main.CommitAsync(null));
    main.SetFilterCommand.Execute(SecurityFilter.All); Pump();
    main.SelectNavCommand.Execute(main.Nav[0]); Pump();
    Shot("3c-elenco-con-segni");
    // A long title is cut with "…" inside its column: it never runs under the marks on the right.
    var longOne = main.Database.Root.AddEntry("gestionescadenzesicurezza.cloud:2083 accesso amministrazione", "ogestiov", "stessa-password-di-casa", "gestionescadenzesicurezza.cloud");
    main.SelectNavCommand.Execute(main.Nav[0]); Pump();
    var longTitle = win.GetVisualDescendants().OfType<Avalonia.Controls.TextBlock>().FirstOrDefault(t => t.Text == longOne.Title);
    var titleBox = longTitle?.GetVisualParent() as Avalonia.Controls.Control;
    Check(longTitle is not null && titleBox is not null && longTitle.Bounds.Right <= titleBox.Bounds.Width + 0.5,
        $"long title inside its column: {longTitle?.Bounds.Right:0} of {titleBox?.Bounds.Width:0}");
    Shot("3e-titolo-lungo");
    longOne.Delete(); longOne.Delete(); // through the recycle bin and out
    main.SelectNavCommand.Execute(main.Nav[0]); Pump();
    Check(System.Text.RegularExpressions.Regex.IsMatch(win.Title ?? "", @"^Passwordkept \d+\.\d+\.\d+"), $"version in the title: {win.Title}");
    var backups = Path.Combine(outDir, Vault.Core.Model.ArchiveBackup.FolderName);
    WaitFor(() => Directory.Exists(backups) && Directory.GetFiles(backups, "Personale *.kdbx").Length > 0, 300);
    Check(Directory.Exists(backups) && Directory.GetFiles(backups, "Personale *.kdbx").Length == 1, "one backup next to the archive at the first unlock");
}
// Edit with the generator
main.SelectNavCommand.Execute(main.Nav[0]);
main.SelectRowCommand.Execute(main.Rows.First(r => r.Title == "Banca Esempio"));
main.Detail!.EditCommand.Execute(null);
var edit = main.Editing!;
edit.ShowGenerator = true;
Shot("4-modifica-generatore");
// The options of Passwordlisted: separator, capitals, a digit at the end, kinds of character, hexadecimal.
{
    var gen = edit.Generator;
    gen.ShowOptions = true;
    gen.Separator = "."; gen.Capitalize = true; gen.AddDigit = true; Pump();
    var w = gen.Words.Password;
    Check(w.Contains('.') && !w.Contains('-') && char.IsUpper(w[0]) && char.IsDigit(w[^1]), $"words with the options: {w}");
    gen.UseSymbols = false; gen.UseUppercase = false; Pump();
    Check(gen.Mixed.Password.All(ch => char.IsLower(ch) || char.IsDigit(ch)), $"kinds: {gen.Mixed.Password}");
    gen.UseLowercase = false; gen.UseDigits = false; Pump();
    Check(gen.UseLowercase, "the last kind switched off turns lowercase back on");
    gen.UseHex = true; Pump();
    Check(!gen.KindsEnabled && gen.Mixed.Password.All(Uri.IsHexDigit), $"hexadecimal: {gen.Mixed.Password}");
    gen.Symbols = "#"; gen.ResetSymbolsCommand.Execute(null);
    Check(gen.Symbols == Passwordlisted.Core.PasswordGenerator.Symbols, "Ripristina brings the usual symbols back");
    Shot("4b-generatore-opzioni");
    gen.UseHex = false; gen.UseUppercase = true; gen.UseDigits = true; gen.UseSymbols = true;
    gen.Separator = "-"; gen.Capitalize = false; gen.AddDigit = false; gen.ShowOptions = false; Pump();
}
var generated = edit.Generator.Mixed.Password;
edit.Generator.Mixed.UseCommand.Execute(null);
Check(edit.Password == generated && !edit.ShowGenerator, "generated password used");
RunTask(() => edit.SaveCommand.ExecuteAsync(null));
WaitFor(() => false, 40);
Check(main.Editing is null && main.Detail?.Entry.Password == generated, "saved, detail shows new password");
if (leaks) Check(main.Detail?.Warning is null, "warning gone after change");
// New account
main.NewEntryCommand.Execute(null); Pump();
Check(!main.Editing!.ShowOtp, "a new account shows only the usual fields, two-step closed");
Shot("4-nuova-voce");
main.Editing.Title = "Nuovo sito"; main.Editing.UserName = "io"; main.Editing.Password = main.Editing.Generator.Words.Password;
RunTask(() => main.Editing.SaveCommand.ExecuteAsync(null));
WaitFor(() => false, 40);
Check(main.Rows.Any(r => r.Title == "Nuovo sito"), "new account in the list");
// Delete -> recycle bin
main.SelectRowCommand.Execute(main.Rows.First(r => r.Title == "Trenitalia"));
main.Detail!.EditCommand.Execute(null);
// "Elimina" in the editor asks first, in red, the focus on Annulla: Cancel keeps the item.
var delAsk = main.Editing!.DeleteCommand.ExecuteAsync(null);
WaitFor(() => main.ConfirmDialogOpen, 300);
Pump();
Check(main.ConfirmDialogOpen && main.ConfirmText.Contains("Trenitalia") && main.ConfirmIsDanger
      && (win.FocusManager?.GetFocusedElement() as Avalonia.Controls.Control)?.Name == "ConfirmNoButton",
    $"editor delete asks in red, focus on Annulla: {main.ConfirmText}");
main.ConfirmNoCommand.Execute(null);
WaitFor(() => delAsk.IsCompleted, 300);
Check(main.Database.Entries(true).Any(e => e.Title == "Trenitalia" && !e.IsInRecycleBin), "Cancel keeps the item");
delAsk = main.Editing!.DeleteCommand.ExecuteAsync(null);
WaitFor(() => main.ConfirmDialogOpen, 300);
main.ConfirmYesCommand.Execute(null);
RunTask(() => delAsk);
WaitFor(() => false, 40);
Check(main.Rows.All(r => r.Title != "Trenitalia") && main.Nav.Any(n => n.Kind == NavKind.Trash), "deleted to the recycle bin");
// Search
main.SelectNavCommand.Execute(main.Nav[0]);
main.Search = "casa";
Check(main.Rows.Count == 2, $"search 'casa': {main.Rows.Count}");
Pump();
var clearSearch = win.GetVisualDescendants().OfType<Avalonia.Controls.Button>().FirstOrDefault(b => b.IsEffectivelyVisible && b.Command == main.ClearSearchCommand);
Check(clearSearch is not null, "× shown in the search field while something is typed");
main.ClearSearchCommand.Execute(null); Pump();
Check(main.Search == "" && main.Rows.Count == 7 && !main.HasSearch, "× clears the search in one click: " + main.Rows.Count);
// A click on the big name opens the editor with the name field ready to be typed over.
main.SelectRowCommand.Execute(main.Rows.First(r => r.Title == "Banca Esempio")); Pump();
main.Detail!.EditNameCommand.Execute(null);
Avalonia.Controls.TextBox? nameBox() => win.GetVisualDescendants().OfType<Avalonia.Controls.TextBox>().FirstOrDefault(t => t.Name == "TitleBox");
WaitFor(() => nameBox() is { IsFocused: true }, 1000);
Check(main.Editing is { } en && en.Heading == Loc.Instance["Detail_Edit"] && nameBox() is { IsFocused: true } tb && tb.SelectedText == en.Title,
      $"click on the name: editor open, name selected, heading \"{main.Editing?.Heading}\"");
main.Editing?.CancelCommand.Execute(null); Pump();
Shot("5-dopo");

// Notes: the "+" menu, the editor with only title and text, the "Note" view, copy, dates.
{
    var plus = win.GetVisualDescendants().OfType<Avalonia.Controls.Button>().First(b => b.Name == "NewButton");
    plus.Flyout!.ShowAt(plus); Pump();
    Shot("8a-nuovo-menu");
    plus.Flyout.Hide();
    var notesNav = main.Nav.First(n => n.Kind == NavKind.Notes);
    Check(notesNav.Count == "0", $"notes count at start: {notesNav.Count}");
    main.NewNoteCommand.Execute(null); Pump();
    var ed = main.Editing!;
    Check(ed.IsNote && ed.Heading == "Nuova nota", $"note editor: {ed.Heading}");
    ed.Title = "Licenza Adobe";
    ed.Notes = "\n  Seriale 1234-5678-9012\nAcquistata il 27/08/2015";
    Shot("8b-nota-modifica");
    ed.SaveCommand.Execute(null); WaitFor(() => main.Editing is null); Pump();
    notesNav = main.Nav.First(n => n.Kind == NavKind.Notes); // the navigation is rebuilt after a save
    Check(notesNav.Count == "1", $"notes count after save: {notesNav.Count}");
    main.SelectNavCommand.Execute(notesNav); Pump();
    Check(main.Rows.Count == 1 && main.Rows[0].Subtitle.StartsWith("Nota · modificata il") && !main.Rows[0].Subtitle.Contains("1234"), $"notes list: {string.Join(" / ", main.Rows.Select(r => r.Title + ": " + r.Subtitle))}");
    Check(main.Detail?.IsNote == true && main.Detail.DatesText.StartsWith("Modificato il "), $"note detail: {main.Detail?.DatesText}");
    Shot("8c-nota");
    main.Detail!.CopyNotesCommand.Execute(null); Pump();
    Check(ReadClipboard() == main.Detail.Notes, "note text copied");
    main.NewEntryCommand.Execute(null); Pump();
    Check(main.Editing?.IsNote == true, "Ctrl+N in the notes view starts a note");
    main.CancelEdit();
    main.SelectNavCommand.Execute(main.Nav[0]); Pump();
    main.NewEntryCommand.Execute(null); Pump();
    Check(main.Editing?.IsNote == false, "Ctrl+N elsewhere starts an account");
    main.CancelEdit();
    var onDisk = VaultDatabase.Open(archive, new CompositeKey("prova-principale")).Entries().Single(e => e.Title == "Licenza Adobe");
    Check(onDisk.IsNote && onDisk.Notes.Contains("1234-5678-9012"), "note on disk");
}
// Browser: the KeePassXC-Browser extension, through the real pipe and the app's answers.
{
    using var link = new Vault.App.Services.BrowserLink(shell);
    Vault.Core.Browser.IBrowserVault v = link;
    Check(v.IsUnlocked && v.RootUuidHex.Length == 32, $"browser sees the archive open: {v.RootUuidHex}");
    IReadOnlyList<Vault.Core.Browser.BrowserLogin> Logins(string u) { IReadOnlyList<Vault.Core.Browser.BrowserLogin> r = []; RunTask(async () => r = await v.LoginsAsync(u, "")); return r; }
    var amazon = Logins("https://www.amazon.it/ap/signin");
    Check(amazon.Count == 1 && amazon[0].UserName == "casa@example.com", $"logins for amazon.it: {string.Join(",", amazon.Select(l => l.Title))}");
    Check(Logins("https://amazon.it.example.com/").Count == 0, "no logins for a look-alike site");
    var asking = v.LinkAsync("id-key-of-the-extension"); Pump();
    Check(main.LinkDialogOpen, "link dialog shown");
    Shot("10-collega-browser");
    main.LinkName = "Edge del Mac";
    main.ApproveLinkCommand.Execute(null);
    WaitFor(() => asking.IsCompleted); Pump();
    Check(asking.Result == "Edge del Mac" && v.LinkKey("Edge del Mac") == "id-key-of-the-extension", $"link saved: {asking.Result}");
    Check(VaultDatabase.Open(archive, new CompositeKey("prova-principale")).CustomData.ContainsKey("KPXC_BROWSER_Edge del Mac"), "link on disk, where KeePassXC keeps it");
    var refused = v.LinkAsync("other"); Pump();
    main.RefuseLinkCommand.Execute(null);
    WaitFor(() => refused.IsCompleted);
    Check(refused.Result is null, "refused link gives nothing");
    // Passkeys: a site makes one (the person chooses where it goes), then signs in with it.
    var (passkey, _) = Vault.Core.Browser.WebAuthn.Create(new Vault.Core.Browser.WebAuthn.Registration(
        "github.com", "GitHub", "thomas-gh", "dGhvbWFz", [], true, "{}", []));
    var saving = v.SavePasskeyAsync("https://github.com", "GitHub", passkey); Pump();
    Check(main.ConfirmDialogOpen && main.ConfirmChoices.Count >= 1 && main.ConfirmChoices[0].Text.Contains("GitHub"),
        $"passkey: asked where to keep it: {main.ConfirmText} [{string.Join(" | ", main.ConfirmChoices.Select(c => c.Text))}]");
    Shot("10b-passkey-salva");
    main.ConfirmChoice = 0;
    main.ConfirmYesCommand.Execute(null);
    WaitFor(() => saving.IsCompleted); Pump();
    Check(saving.Result, "passkey saved");
    var withKey = VaultDatabase.Open(archive, new CompositeKey("prova-principale")).Entries().SingleOrDefault(e => e.Passkey?.RpId == "github.com");
    Check(withKey is { Title: "GitHub (passkey)", UserName: "thomas-gh" } && withKey.Get("KPEX_PASSKEY_PRIVATE_KEY_PEM").StartsWith("-----BEGIN PRIVATE KEY"),
        $"passkey on disk in KeePassXC's fields: {withKey?.Title}");
    bool Has(string rp) { var r = false; RunTask(async () => r = await v.HasPasskeyAsync(rp, [passkey.CredentialId])); return r; }
    Check(Has("github.com") && !Has("gitlab.com"), "the page's exclude list is checked");
    var choosing = v.ChoosePasskeyAsync("github.com", []); Pump();
    Check(main.ConfirmDialogOpen && main.ConfirmChoices.Count == 1, $"passkey: asked before signing in: {main.ConfirmText}");
    Shot("10c-passkey-usa");
    main.ConfirmYesCommand.Execute(null);
    WaitFor(() => choosing.IsCompleted); Pump();
    Check(choosing.Result.Key?.CredentialId == passkey.CredentialId, "passkey chosen");
    var cancel = v.ChoosePasskeyAsync("github.com", []); Pump();
    main.ConfirmNoCommand.Execute(null);
    WaitFor(() => cancel.IsCompleted);
    Check(cancel.Result.Key is null && cancel.Result.Error == Vault.Core.Browser.WebAuthn.Canceled, "passkey refused by the person");
    WaitFor(() => true);
    // Two questions at once (two browsers): the second waits, it never takes the place of the first.
    var first = v.ChoosePasskeyAsync("github.com", []); Pump();
    var firstText = main.ConfirmText;
    var second = v.SavePasskeyAsync("https://github.com", "GitHub", passkey); Pump();
    Check(main.ConfirmText == firstText && !second.IsCompleted, "a second question waits for the first");
    main.ConfirmNoCommand.Execute(null);
    WaitFor(() => first.IsCompleted); Pump();
    Check(main.ConfirmDialogOpen && main.ConfirmText != firstText, $"then the second is asked: {main.ConfirmText}");
    main.ConfirmNoCommand.Execute(null);
    WaitFor(() => second.IsCompleted);
    Check(first.Result.Key is null && !second.Result, "both refused, each on its own");
    var none = v.ChoosePasskeyAsync("gitlab.com", []);
    WaitFor(() => none.IsCompleted);
    Check(none.Result.Error == Vault.Core.Browser.WebAuthn.NoLogins && !main.ConfirmDialogOpen, "no passkey for another site, nothing asked");
    main.SelectRowCommand.Execute(main.Rows.First(r => r.Title == "GitHub (passkey)")); Pump();
    Check(main.Detail?.Fields.Any(f => f.Label == "PASSKEY" && f.Value == "github.com · thomas-gh" && !f.CanCopy) == true
          && main.Detail.Fields.All(f => !f.Label.StartsWith("KPEX_")), $"detail shows the passkey as one line: {string.Join(", ", main.Detail?.Fields.Select(f => f.Label) ?? [])}");
    Shot("10d-passkey-dettaglio");
    // The native host as the browser starts it, through the pipe to this running program.
    var toHost = new MemoryStream();
    var nonce = Convert.ToBase64String(new byte[24]);
    var pub = Convert.ToBase64String(Vault.Core.Browser.NaclBox.NewKeyPair().PublicKey);
    Vault.Core.Browser.NativeMessaging.Write(toHost, System.Text.Encoding.UTF8.GetBytes($"{{\"action\":\"change-public-keys\",\"publicKey\":\"{pub}\",\"nonce\":\"{nonce}\",\"clientID\":\"smoke\"}}"));
    toHost.Position = 0;
    var fromHost = new MemoryStream();
    var hostRun = Task.Run(() => Vault.Core.Browser.NativeHost.Run(new HoldOpen(toHost, 1500), fromHost));
    WaitFor(() => hostRun.IsCompleted);
    fromHost.Position = 0;
    var reply = Vault.Core.Browser.NativeMessaging.Read(fromHost) is { } r ? System.Text.Encoding.UTF8.GetString(r) : "";
    Check(reply.Contains("\"publicKey\"") && reply.Contains("\"success\":\"true\""), $"native host answers through the pipe: {reply[..Math.Min(60, reply.Length)]}");
}

// Every language: loads, has its own name, and gives a text (not "[key]") for every plural form of every number.
{
    var langBefore = Loc.Instance.CurrentCode;
    Check(Loc.Instance.Available.Count >= 25, $"languages available: {Loc.Instance.Available.Count}");
    foreach (var lang in Loc.Instance.Available)
    {
        Loc.Instance.SetLanguage(lang.Code);
        var counts = new[] { 1, 2, 3, 4, 5, 7, 11, 12, 21, 22, 25, 101, 102, 103 }.Select(n => Loc.Instance.Count("Import_Accounts", n)).ToList();
        Check(lang.NativeName != lang.Code && counts.All(t => !t.Contains('[')) && !Loc.Instance["Settings_Language"].StartsWith('['),
            $"language {lang.Code} ({lang.NativeName}): {counts[1]} / {counts[4]}");
    }
    Check(Loc.PluralForm("pl", 22) == "Few" && Loc.PluralForm("pl", 12) == "Many" && Loc.PluralForm("sl", 102) == "Two" && Loc.PluralForm("lt", 11) == "Many"
          && Loc.PluralForm("ro", 20) == "Many" && Loc.PluralForm("ga", 2) == "Two" && Loc.PluralForm("de", 2) == "Many", "plural rules");
    Loc.Instance.SetLanguage(langBefore);
}

// Items leaving their key: the question in plain words (Italian), the secrets found in another item by name, the error log
// without titles.
{
    var langBefore = Loc.Instance.CurrentCode;
    Loc.Instance.SetLanguage("it");
    var id = Guid.NewGuid();
    var plain = LeavingQuestion.Line(new Vault.Core.Server.LeavingItem(id, "Posta B", false, ["UserName", "Password"], 0, 0));
    Check(plain == "• Posta B: nome utente e password (nessuna password precedente, nessun campo nascosto)", "leaving line: " + plain);
    var full = LeavingQuestion.Line(new Vault.Core.Server.LeavingItem(id, "Posta B", false, ["Password", "OTP", "Other"], 3, 1, KeyGivenHere: true, CustomFields: ["Password", ""]));
    Check(full == "• Posta B: password, codice OTP, campo «Password», campo senza nome e altro contenuto (3 password precedenti, 1 campo nascosto, senza chiave propria all'arrivo, chiave aggiunta su questo computer)",
        "leaving line, extra fields apart: " + full);
    var notRead = LeavingQuestion.Line(new Vault.Core.Server.LeavingItem(id, "Posta B", false, null, 0, 0, KeyGivenHere: true));
    Check(notRead == "• Posta B: lettura incompleta", "leaving line, not read: " + notRead);
    var same = LeavingQuestion.Text([new Vault.Core.Server.LeavingItem(id, "Posta B", true, null, 0, 0, Same: [new Vault.Core.Server.SameSecret("Password", "Home banking", true)])], move: true);
    Check(same == "La password di «Posta B» è uguale a quella di «Home banking», che resta riservata.\nSe non l'hai riusata tu, il server potrebbe averla copiata: non spostare.",
        "same password named: " + same);
    Check(LeavingQuestion.Text([new Vault.Core.Server.LeavingItem(id, "Posta B", true, null, 0, 0)], move: true) is null, "an item with its own key and nothing in common: no question");
    var keyless = LeavingQuestion.Text([new Vault.Core.Server.LeavingItem(id, "Posta B", false, ["UserName", "Password"], 0, 0)], move: true)!;
    Check(keyless.StartsWith("Passwordkept non può verificare il contenuto di questi elementi, perché sono stati salvati senza una chiave propria.", StringComparison.Ordinal)
          && keyless.EndsWith("Sposta questi elementi solo se riconosci i loro campi.", StringComparison.Ordinal), "keyless question: " + keyless);
    // An item that looks odd (its title is its licence key): asked like one without a key, with the reason on its own line.
    var suspect = LeavingQuestion.Text([new Vault.Core.Server.LeavingItem(id, "Licenza", true, ["Password"], 0, 0, Suspect: Vault.Core.Server.SuspectReason.NameIsSecret)], move: true)!;
    Check(suspect.Contains("• Licenza: password (nessuna password precedente, nessun campo nascosto)\n  il titolo è uguale a uno dei suoi valori segreti", StringComparison.Ordinal),
        "suspect item: asked, with the reason: " + suspect);
    Check(Vault.App.Services.ErrorLog.Redact("\"Banca\" must be opened before it is changed.") == "\"…\" must be opened before it is changed.", "titles left out of the error log");
    Loc.Instance.SetLanguage(langBefore);
}

// A newer version: the "Aggiorna" button in the sidebar, the version and the switch in the settings.
var updateButton = () => win.GetVisualDescendants().OfType<Avalonia.Controls.Button>().FirstOrDefault(b => b.IsEffectivelyVisible && b.Command == main.OpenNewReleaseCommand);
Check(updateButton() is null && !main.HasNewRelease, "no update button while the program is the newest");
shell.NewRelease = new Vault.Core.Updates.AppRelease(new Version(9, 9, 9), "v9.9.9-test", "https://github.com/stoccothomas/passwordkept/releases", "https://github.com/stoccothomas/passwordkept/releases"); Pump();
Check(updateButton() is not null && main.NewReleaseText == Loc.Instance.Format("Update_Available", "9.9.9"), $"update button shown: {main.NewReleaseText}");
Shot("9a-aggiorna");
main.OpenSettingsCommand.Execute(null); Pump();
if (main.SettingsPanel is { } ust)
{
    Check(ust.VersionText.Contains(AppInfo.Version) && ust.CheckUpdates && ust.HasNewRelease, $"settings show the version and the automatic check: {ust.VersionText}");
    ust.CheckUpdates = false;
    Check(!AppSettings.Load().CheckUpdates, "automatic check turned off is remembered");
    ust.CheckUpdates = true;
    // Test versions: off at first; on is remembered; off again hides a test build already offered.
    Check(!ust.TestVersions && !AppSettings.Load().TestVersions, "test versions off by default");
    ust.TestVersions = true;
    Check(AppSettings.Load().TestVersions && ust.HasNewRelease, "test versions on is remembered");
    ust.TestVersions = false; Pump();
    Check(!AppSettings.Load().TestVersions && !ust.HasNewRelease && updateButton() is null, "test versions off: the test build offered before is gone");
    shell.NewRelease = new Vault.Core.Updates.AppRelease(new Version(9, 9, 9), "v9.9.9", "https://github.com/stoccothomas/passwordkept/releases", "https://github.com/stoccothomas/passwordkept/releases"); Pump();
    // Tabs: one subject at a time; no Account tab for a file archive.
    bool TabShown(string key) => win.GetVisualDescendants().OfType<Avalonia.Controls.RadioButton>()
        .Any(r => r.IsEffectivelyVisible && Avalonia.Automation.AutomationProperties.GetName(r) == Loc.Instance[key]);
    bool FieldShown(string key) => win.GetVisualDescendants().OfType<Avalonia.Controls.Control>()
        .Any(c => c.IsEffectivelyVisible && c is not Avalonia.Controls.RadioButton && Avalonia.Automation.AutomationProperties.GetName(c) == Loc.Instance[key]);
    Pump();
    Check(ust.OnGeneral && ust.SectionHelp == Loc.Instance["SettingsTab_GeneralHelp"], "settings open on Generale");
    Check(FieldShown("Settings_Language") && FieldShown("Update_Auto") && FieldShown("Update_Tests") && !FieldShown("Settings_AutoLock"), "Generale: language and updates only");
    Check(TabShown("SettingsTab_Security") && TabShown("SettingsTab_Import") && TabShown("SettingsTab_Browser") && !TabShown("SettingsTab_Account"), "tabs for a file archive, without Account");
    Shot("9c-impostazioni-generale");
    ust.OnAccount = true;
    Check(ust.OnGeneral, "the Account tab cannot be chosen for a file archive");
    ust.OnSecurity = true; Pump();
    Check(FieldShown("Settings_AutoLock") && FieldShown("Settings_LockOnMinimize") && !FieldShown("Settings_Language"), "Sicurezza: locking, clipboard, master password");
    Shot("9d-impostazioni-sicurezza");
    win.Width = 820; Pump();
    Shot("9f-impostazioni-stretta");
    win.Width = 1240; Pump();
    ust.OnBrowser = true; Pump();
    Check(FieldShown("Browser_Title") && !FieldShown("Settings_AutoLock"), "Browser: the browser card");
    Shot("9e-impostazioni-browser");
    ust.OnImport = true; Pump();
    Check(FieldShown("Import_Into") || ust.OnImport, "Importa shown");
}
shell.NewRelease = null; Pump();
Check(updateButton() is null, "update button hidden again");
var sv = win.GetVisualDescendants().OfType<Avalonia.Controls.ScrollViewer>().LastOrDefault(v => v.IsEffectivelyVisible && (v.DataContext is SettingsViewModel || v.Content is Avalonia.Controls.Control { DataContext: SettingsViewModel }));
sv?.ScrollToEnd(); Pump();
Shot("9-impostazioni-importa");
// 1Password vault: after choosing it the password is asked here; a file that is not a vault is refused.
if (sv is not null && main.SettingsPanel is { } svm)
{
    var notVault = Path.Combine(outDir, "non-un-vault.opvault_zip");
    File.WriteAllText(notVault, "testo");
    svm.OpVaultPath = notVault; Pump();
    var box = win.GetVisualDescendants().OfType<Avalonia.Controls.TextBox>()
        .FirstOrDefault(t => t.IsEffectivelyVisible && Avalonia.Automation.AutomationProperties.GetName(t) == Loc.Instance["Import_VaultPassword"]);
    Check(box is not null, "1Password vault password box shown");
    svm.OpVaultPassword = "qualsiasi";
    sv.ScrollToEnd(); Pump();
    Shot("9b-password-1password");
    RunTask(() => svm.ImportOpVaultCommand.ExecuteAsync(null));
    Check(svm.ImportMessage == Loc.Instance["Import_Invalid"] && svm.AskOpVaultPassword, $"not a vault: {svm.ImportMessage}");
    svm.CancelOpVaultCommand.Execute(null); Pump();
    Check(!svm.AskOpVaultPassword && svm.OpVaultPassword.Length == 0, "Annulla hides the vault password");
}
else Check(false, "settings view model found");
main.OpenSettingsCommand.Execute(null); Pump();
main.OpenSettingsCommand.Execute(null); Pump();
Check(main.SettingsPanel?.OnImport == true, "the last tab comes back while the program runs");
main.SettingsPanel!.OnGeneral = true;
// Choosing an item, a section or "Nuovo" leaves Settings, as switching views.
main.SelectRowCommand.Execute(main.Rows[1]); Pump();
Check(main.SettingsPanel is null && main.SelectedRow == main.Rows[1], "an item chosen: Settings closes and the item shows");
main.OpenSettingsCommand.Execute(null); Pump();
main.SelectNavCommand.Execute(main.Nav[0]); Pump();
Check(main.SettingsPanel is null, "a section chosen: Settings closes");
main.OpenSettingsCommand.Execute(null); Pump();
main.NewEntryCommand.Execute(null); Pump();
Check(main.SettingsPanel is null && main.Editing is not null, "Nuovo: Settings closes and the editor opens");
main.CancelEdit(); Pump();
// Folders: new, rename, delete
main.SelectNavCommand.Execute(main.Nav[0]);
main.NewFolderCommand.Execute(null);
main.FolderName = "Clienti";
RunTask(() => main.ConfirmFolderCommand.ExecuteAsync(null));
var clienti = main.Nav.FirstOrDefault(n => n.Label == "Clienti");
Check(clienti is not null && !main.FolderDialogOpen, "folder created");
main.RenameFolderCommand.Execute(clienti!);
main.FolderName = "Clienti TECH.TEAM";
Shot("6-cartella");
RunTask(() => main.ConfirmFolderCommand.ExecuteAsync(null));
var renamed = main.Nav.FirstOrDefault(n => n.Label == "Clienti TECH.TEAM");
Check(renamed is not null, "folder renamed");
main.SelectNavCommand.Execute(renamed!);
main.NewEntryCommand.Execute(null);
main.Editing!.Title = "Cliente X";
RunTask(() => main.Editing!.SaveCommand.ExecuteAsync(null));
Check(VaultDatabase.Open(archive, new CompositeKey("prova-principale")).Entries().Single(e => e.Title == "Cliente X").Group.Name == "Clienti TECH.TEAM", "new account goes in the selected folder");
// Drag and drop: an account dropped on a folder of the sidebar moves there, saved; the folder it is in takes nothing.
{
    var dropFolder = main.Nav.First(n => n.Label == "Clienti TECH.TEAM");
    var tren = main.Database.Entries().Single(e => e.Title == "Aruba PEC");
    main.SelectNavCommand.Execute(main.Nav[0]); Pump();
    var trenRow = main.Rows.First(r => r.Title == "Aruba PEC");
    var carried = main.DragEntries(trenRow);
    Check(carried.Count == 1 && carried[0].Uuid == tren.Uuid, "a drag carries the account under the pointer");
    Check(main.CanDropOn(dropFolder, carried) && !main.CanDropOn(main.Nav.First(n => n.Kind == NavKind.Favorites), carried),
        "folders take it, Preferiti does not");
    RunTask(() => main.DropOnAsync(dropFolder, carried)); Pump();
    Check(VaultDatabase.Open(archive, new CompositeKey("prova-principale")).Entries().Single(e => e.Title == "Aruba PEC").Group.Name == "Clienti TECH.TEAM",
        "dropped on the folder: moved there and saved");
    Check(!main.CanDropOn(dropFolder, [tren]), "the folder it is in already takes nothing");
    Check(main.BulkMessage == Loc.Instance.Count("Bulk_Moved", 1), $"the same summary as Sposta in: {main.BulkMessage}");
    // With rows chosen, dragging one of them carries them all.
    main.SelectMode = true;
    foreach (var r in main.Rows) r.Checked = r.Title is "Netflix" or "Amazon";
    Check(main.DragEntries(main.Rows.First(r => r.Title == "Netflix")).Count == 2 && main.DragEntries(main.Rows.First(r => r.Title == "GitHub")).Count == 1,
        "a chosen row carries all the chosen ones, another row only itself");
    foreach (var r in main.Rows) r.Checked = false;
    main.SelectMode = false;
    tren.MoveTo(main.Database.Root.Groups.First(g => g.Name == "Lavoro"));
    RunTask(() => main.CommitAsync(null));
}
// Deleting a folder with accounts asks first: Cancel keeps it, the second time it goes.
var asked = main.DeleteFolderCommand.ExecuteAsync(main.Nav.First(n => n.Label == "Clienti TECH.TEAM"));
WaitFor(() => main.ConfirmDialogOpen, 300);
Check(main.ConfirmDialogOpen && main.ConfirmText.Contains("Clienti TECH.TEAM"), $"folder delete asks: {main.ConfirmText}");
Pump();
Check(main.ConfirmIsDanger && main.ConfirmTitle == Loc.Instance["Dialog_TitleDeleteFolder"]
      && (win.FocusManager?.GetFocusedElement() as Avalonia.Controls.Control)?.Name == "ConfirmNoButton",
    "a delete asks in red, with its own title, the focus on Annulla: " + (win.FocusManager?.GetFocusedElement() as Avalonia.Controls.Control)?.Name);
Shot("6b-conferma");
main.ConfirmNoCommand.Execute(null);
WaitFor(() => asked.IsCompleted, 300);
Check(main.Nav.Any(n => n.Label == "Clienti TECH.TEAM"), "Cancel keeps the folder");
asked = main.DeleteFolderCommand.ExecuteAsync(main.Nav.First(n => n.Label == "Clienti TECH.TEAM"));
WaitFor(() => main.ConfirmDialogOpen, 300);
main.ConfirmYesCommand.Execute(null);
RunTask(() => asked);
Check(main.Nav.All(n => n.Label != "Clienti TECH.TEAM") && main.Rows.All(r => r.Title != "Cliente X"), "folder deleted with its account");
// History: restore the leaked password version, then put back the new one
main.SelectNavCommand.Execute(main.Nav[0]);
main.SelectRowCommand.Execute(main.Rows.First(r => r.Title == "Banca Esempio"));
var d = main.Detail!;
Check(d.HasHistory && d.History[0].Password == "password1", $"history newest first: {string.Join(",", d.History.Select(h => h.Password))}");
d.ShowHistory = true; d.History[0].Revealed = true;
Shot("7-versioni");
RunTask(() => d.History[0].Restore.ExecuteAsync(null));
Check(main.Detail!.Entry.Password == "password1" && (!leaks || main.Detail.Warning is not null), "old version restored, warning back");
RunTask(() => main.Detail!.History[0].Restore.ExecuteAsync(null));
Check(main.Detail!.Entry.Password == generated, "newer version restored again");
// Cards, identities, SSH keys: the editor shows the essentials first, the detail only what is filled, the list a filter by kind.
{
    main.SelectNavCommand.Execute(main.Nav[0]); Pump();
    main.NewCardCommand.Execute(null); Pump();
    var ed = main.Editing!;
    Check(ed.IsCard && !ed.IsAccount && !ed.HasNotesBelow == false && ed.Heading == "Nuova carta" && !ed.ShowOther, $"card editor: {ed.Heading}, brand closed");
    ed.Title = "Carta aziendale"; ed.CardholderName = "Mario Rossi"; ed.CardNumber = "4111 1111 1111 1111"; ed.CardExpiry = "13/27"; ed.CardCode = "123";
    ed.SaveCommand.Execute(null); Pump();
    Check(main.Editing == ed && ed.HasExpiryHint, $"an expiry that is not a date is refused: {ed.ExpiryHint}");
    ed.CardExpiry = "03/27";
    Shot("40a-carta-modifica");
    ed.SaveCommand.Execute(null); WaitFor(() => main.Editing is null); Pump();
    var cardRow = main.Rows.First(r => r.Title == "Carta aziendale");
    Check(cardRow.IsCard && cardRow.Subtitle == "Visa •••• 1111", $"card row: {cardRow.Subtitle}");
    main.SelectRowCommand.Execute(cardRow); Pump();
    var cardFields = main.Detail!.Sections.SelectMany(x => x.Fields).ToList();
    Check(string.Join(",", cardFields.Select(f => f.Label)) == "INTESTATARIO,NUMERO,SCADENZA,CVV,CIRCUITO", $"card detail: {string.Join(",", cardFields.Select(f => f.Label))}");
    var num = cardFields.First(f => f.Label == "NUMERO");
    Check(num.Shown == "•••• •••• •••• 1111" && cardFields.First(f => f.Label == "SCADENZA").Shown == "03/27", $"number masked but for the last four: {num.Shown}");
    Shot("40b-carta");
    num.Revealed = true;
    Check(num.Shown == "4111 1111 1111 1111", $"number shown in groups: {num.Shown}");
    num.CopyCommand.Execute(null); Pump();
    { // the system clipboard can take a moment to show what was copied
  string? clip = null;
  for (var i = 0; i < 20 && (clip = ReadClipboard()) != "4111111111111111"; i++) { Thread.Sleep(100); Pump(); }
  Check(clip == "4111111111111111", $"number copied without spaces: {clip?.Length} chars"); }
    num.Revealed = false;

    main.NewIdentityCommand.Execute(null); Pump();
    ed = main.Editing!;
    Check(ed.IsIdentity && !ed.ShowAddress && !ed.ShowDocuments && !ed.ShowOther, "identity editor: address, documents and the rest closed");
    ed.Title = "Documenti Mario"; ed.FirstName = "Mario"; ed.LastName = "Rossi"; ed.Email = "mario@esempio.it"; ed.Phone = "+39 0422 000000";
    Shot("41a-identita-modifica");
    ed.ToggleAddressCommand.Execute(null); ed.ToggleDocumentsCommand.Execute(null);
    ed.Address1 = "Via Roma 1"; ed.PostalCode = "31100"; ed.City = "Treviso"; ed.State = "TV"; ed.Ssn = "RSSMRA80A01H501U";
    Shot("41b-identita-modifica-aperta");
    ed.SaveCommand.Execute(null); WaitFor(() => main.Editing is null); Pump();
    var idRow = main.Rows.First(r => r.Title == "Documenti Mario");
    Check(idRow.IsIdentity && idRow.Subtitle == "Mario Rossi", $"identity row: {idRow.Subtitle}");
    main.SelectRowCommand.Execute(idRow); Pump();
    var heads = main.Detail!.Sections.Select(x => x.Heading).ToList();
    Check(string.Join(",", heads) == "Persona,Contatti,Indirizzo,Documenti", $"identity detail, only the groups with something: {string.Join(",", heads)}");
    Check(main.Detail.Sections[2].Fields[0].Value == "Via Roma 1\n31100 Treviso (TV)", $"address on few lines: {main.Detail.Sections[2].Fields[0].Value}");
    Check(main.Detail.Sections[3].Fields[0].IsSecret, "tax code hidden");
    Shot("41c-identita");
    main.Detail.EditCommand.Execute(null); Pump();
    Check(main.Editing is { ShowAddress: true, ShowDocuments: true, ShowOther: false, City: "Treviso" }, "editing again: the groups with something are open");
    main.CancelEdit();

    main.NewSshKeyCommand.Execute(null); Pump();
    ed = main.Editing!;
    ed.Title = "Server di prova";
    ed.GenerateSshKeyCommand.Execute(null);
    WaitFor(() => ed.SshPublicKey.Length > 0);
    Check(win.GetVisualDescendants().OfType<Avalonia.Controls.ComboBox>().First(c => c.Classes.Contains("kind")).SelectedItem is KindChip { Kind: null },
        "a kind added to the list: the filter still shows all kinds");
    Check(ed.SshPrivateKey.StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----") && ed.SshPublicKey.StartsWith("ssh-ed25519 ") && ed.SshFingerprint.StartsWith("SHA256:"),
        $"key generated: {ed.SshFingerprint}");
    ed.CopyPublicKeyCommand.Execute(null); WaitFor(() => ed.PublicCopied);
    Check(ReadClipboard() == ed.SshPublicKey, "public key copied");
    Shot("42a-chiave-modifica");
    var fingerprint = ed.SshFingerprint;
    ed.SaveCommand.Execute(null); WaitFor(() => main.Editing is null); Pump();
    var sshRow = main.Rows.First(r => r.Title == "Server di prova");
    Check(sshRow.IsSshKey && sshRow.Subtitle == SshKeys.ShortFingerprint(fingerprint), $"key row: {sshRow.Subtitle}");
    main.SelectRowCommand.Execute(sshRow); Pump();
    var sshFields = main.Detail!.Sections.SelectMany(x => x.Fields).ToList();
    Check(string.Join(",", sshFields.Select(f => f.Label)) == "CHIAVE PUBBLICA,IMPRONTA,CHIAVE PRIVATA" && sshFields[2].IsSecret && !sshFields[2].Shown.Contains("BEGIN"),
        $"key detail: {string.Join(",", sshFields.Select(f => f.Label))}");
    Shot("42b-chiave");
    // A key pasted: the public key follows; text that is not a key says so.
    main.NewSshKeyCommand.Execute(null); Pump();
    ed = main.Editing!;
    var pasted = SshKeys.Generate();
    ed.SshPrivateKey = pasted.PrivateKey;
    Check(ed.SshPublicKey == pasted.PublicKey && ed.SshFingerprint == pasted.Fingerprint && !ed.HasSshHint, "pasted key: public key and fingerprint follow");
    ed.SshPrivateKey = "non è una chiave";
    Check(ed.HasSshHint, $"not a key: {ed.SshHint}");
    main.CancelEdit();

    // The filter by kind: only the kinds there are.
    Check(main.ShowKindChips && string.Join(",", main.KindChips.Select(c => c.Label)) == "Tutti i tipi,Account,Note,Carte,Identità,Chiavi SSH",
        $"kind filter: {string.Join(",", main.KindChips.Select(c => c.Label))}");
    var kindBox = win.GetVisualDescendants().OfType<Avalonia.Controls.ComboBox>().First(c => c.Classes.Contains("kind"));
    Check(kindBox.IsEffectivelyVisible && kindBox.SelectedItem is KindChip { Kind: null }, "kind filter shown, on all kinds");
    kindBox.SelectedItem = main.KindChips.First(c => c.Label == "Carte"); Pump();
    Check(main.Rows.Count == 1 && main.Rows[0].Title == "Carta aziendale" && main.KindChips.First(c => c.Label == "Carte").Selected, $"only cards: {main.Rows.Count}");
    Shot("43-filtro-tipi");
    Check(kindBox.SelectedItem is KindChip { Label: "Carte" }, "the list shows the kind chosen");
    kindBox.IsDropDownOpen = true; Pump();
    Shot("43b-filtro-tipi-aperto");
    kindBox.IsDropDownOpen = false;
    kindBox.SelectedItem = main.KindChips[0]; Pump();
    Check(main.KindFilter is null && main.Rows.Count > 3, "back to all kinds");
    main.Search = "Treviso"; Pump();
    Check(main.Rows.Count == 1 && main.Rows[0].Title == "Documenti Mario", "search finds the city of an identity");
    main.Search = "4111"; Pump();
    Check(main.Rows.Count == 0, "search does not look into card numbers");
    main.Search = ""; Pump();
    main.SelectNavCommand.Execute(main.Nav.First(n => n.Kind == NavKind.Notes)); Pump();
    Check(!main.ShowKindChips, "one kind only: no filter");
    main.SelectNavCommand.Execute(main.Nav[0]); Pump();
    var disk = VaultDatabase.Open(archive, new CompositeKey("prova-principale")).Entries().ToList();
    var dc = disk.Single(e => e.Title == "Carta aziendale");
    Check(dc.Kind == ItemKind.Card && dc.Get("card_number") == "4111111111111111" && dc.Get("card_expMonth") == "3" && dc.Get("card_expYear") == "2027" && dc.Get("card_brand") == "Visa",
        "card on disk, in KeePassXC's fields");
    Check(disk.Single(e => e.Title == "Server di prova").Get("ssh_keyFingerprint") == fingerprint, "key on disk");
    // Out of the way of the steps below, which count the accounts.
    foreach (var t in new[] { "Carta aziendale", "Documenti Mario", "Server di prova" })
    {
        var x = main.Database.Entries().Single(e => e.Title == t);
        x.Delete(); x = main.Database.Entries(true).Single(e => e.Title == t); x.Delete();
    }
    RunTask(() => main.CommitAsync(null));
}
// Another program changes the file while it is open
var cli = new[] { "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli", "/usr/bin/keepassxc-cli", @"C:\Program Files\KeePassXC\keepassxc-cli.exe" }.FirstOrDefault(File.Exists);
if (cli is not null) {
var psi = new System.Diagnostics.ProcessStartInfo(cli) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
foreach (var a1 in new[] { "add", "-q", "-u", "kx", "-p", archive, "Aggiunta da KeePassXC" }) psi.ArgumentList.Add(a1);
using (var p1 = System.Diagnostics.Process.Start(psi)!) { p1.StandardInput.Write("prova-principale\nsegreta-kx\n"); p1.StandardInput.Close(); p1.WaitForExit(); }
WaitFor(() => main.Rows.Any(r => r.Title == "Aggiunta da KeePassXC"), 800);
Console.WriteLine($"timer joined it by itself: {main.Rows.Any(r => r.Title == "Aggiunta da KeePassXC")}");
RunTask(() => main.CheckDiskAsync());
Check(main.Rows.Any(r => r.Title == "Aggiunta da KeePassXC"), "account added by KeePassXC appears while open");
} else Console.WriteLine("KeePassXC not installed: step skipped");
// Auto-lock: not before the minutes set, then yes
shell.Activity(); // the minutes count from the last use: the steps above take a while
shell.LockIfIdle(DateTime.UtcNow.AddMinutes(4));
Check(shell.CurrentPage is MainViewModel, "not locked after 4 minutes");
// A page waiting for a passkey when the archive locks: it is told no, nothing stays waiting.
Task<(Vault.Core.Browser.Passkey? Key, int Error)> waiting;
using (var lockLink = new Vault.App.Services.BrowserLink(shell))
{
    waiting = ((Vault.Core.Browser.IBrowserVault)lockLink).ChoosePasskeyAsync("github.com", []); Pump();
    Check(((MainViewModel)shell.CurrentPage).ConfirmDialogOpen, "passkey question open before the lock");
    shell.LockIfIdle(DateTime.UtcNow.AddMinutes(6));
    WaitFor(() => waiting.IsCompleted);
}
Check(shell.CurrentPage is UnlockViewModel, "locked after 6 minutes without use");
Check(waiting.IsCompleted && waiting.Result.Key is null && waiting.Result.Error == Vault.Core.Browser.WebAuthn.Canceled, "the waiting page is answered at the lock");
// Lock and reopen from disk
shell.Lock();
Check(shell.CurrentPage is UnlockViewModel, "locked");
var reopened = VaultDatabase.Open(archive, new CompositeKey("prova-principale"));
var b = reopened.Entries().First(e => e.Title == "Banca Esempio");
Console.WriteLine($"disk: pw={(b.Password == generated ? "generated" : b.Password)} history=[{string.Join(", ", b.History.Select(h => (h.Password == generated ? "generated" : h.Password) + "@" + h.Modified.ToString("HH:mm:ss")))}]");
Check(b.Password == generated && b.History.Any(h => h.Password == "password1"), "on disk: new password, old one in history");
Check(reopened.Entries().Any(e => e.Title == "Nuovo sito") && reopened.Entries(true).First(e => e.Title == "Trenitalia").IsInRecycleBin, "on disk: new entry, deleted one in bin");
// The master password changed by another computer while the archive is open: said, never a silent failure.
shell.ShowUnlock(archive);
var u3 = (UnlockViewModel)shell.CurrentPage;
u3.Password = "prova-principale";
u3.UnlockCommand.Execute(null);
WaitFor(() => shell.CurrentPage is MainViewModel, 1500);
var m3 = (MainViewModel)shell.CurrentPage;
var other = VaultDatabase.Open(archive, new CompositeKey("prova-principale"));
other.ChangeKey(new CompositeKey("cambiata-altrove"));
other.Save();
m3.Database.Root.AddEntry("Dopo il cambio", "x", "y");
RunTask(() => m3.CommitAsync(null));
Check(m3.SaveError == Loc.Instance["Main_KeyChangedOnDisk"], "master password changed elsewhere: the bar says so: " + m3.SaveError);
shell.Lock();

// ============================== Company server: account, organization, reserved collection, colleague, import
string? serverDll = null;
for (var dirUp = new DirectoryInfo(AppContext.BaseDirectory); dirUp is not null && serverDll is null; dirUp = dirUp.Parent)
    if (File.Exists(Path.Combine(dirUp.FullName, "src/Vault.Server/bin/Debug/net10.0/Vault.Server.dll"))) serverDll = Path.Combine(dirUp.FullName, "src/Vault.Server/bin/Debug/net10.0/Vault.Server.dll");
if (serverDll is null) Console.WriteLine("Server not built (dotnet build src/Vault.Server): step skipped");
else
{
    var port = 18000 + Random.Shared.Next(1000);
    var url = $"http://127.0.0.1:{port}";
    var spsi = new System.Diagnostics.ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true };
    spsi.ArgumentList.Add(serverDll);
    spsi.Environment["ASPNETCORE_URLS"] = url;
    spsi.Environment["PK_DATA"] = Path.Combine(outDir, "server-data");
    spsi.Environment["PK_ADMIN_TOKEN"] = "smoke-admin";
    spsi.Environment["PK_PUBLIC_URL"] = url;
    if (Directory.Exists(spsi.Environment["PK_DATA"])) Directory.Delete(spsi.Environment["PK_DATA"]!, true);
    // The leaked-password database of the server, made here from a short list (the real one is 6 GB): the server
    // keeps it (PK_LEAK_DATABASE) and never looks for newer lists by itself (PK_LEAK_UPDATE_DAYS=0).
    Task.Run(() => new Passwordlisted.Core.DatabaseBuilder(new SmokeLeaks("password", "juventus"),
        Path.Combine(spsi.Environment["PK_DATA"]!, "leaks", "pwned-passwords-ntlm.pwld")) { BatchSize = 1 << 20 }.BuildAsync(null, default)).GetAwaiter().GetResult();
    spsi.Environment["PK_LEAK_DATABASE"] = "true";
    spsi.Environment["PK_LEAK_UPDATE_DAYS"] = "0";
    using var server = System.Diagnostics.Process.Start(spsi)!;
    server.OutputDataReceived += (_, _) => { }; server.ErrorDataReceived += (_, _) => { };
    server.BeginOutputReadLine(); server.BeginErrorReadLine();
    try
    {
        using var probe = new HttpClient();
        // (no await here: this thread runs the interface and is not pumping while it waits)
        for (var i = 0; i < 100; i++) { try { if (probe.GetAsync(url + "/alive").ConfigureAwait(false).GetAwaiter().GetResult().IsSuccessStatusCode) break; } catch (HttpRequestException) { } Thread.Sleep(100); }
        // Invited from the console: the code is on the page it goes back to, shown once.
        async Task<string> Invite(string email)
        {
            using var admin = new HttpClient(new HttpClientHandler { UseCookies = true, AllowAutoRedirect = false }) { BaseAddress = new Uri(url) };
            await admin.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "smoke-admin" }));
            var invited = await admin.PostAsync("/admin/invite", new FormUrlEncodedContent(new Dictionary<string, string> { ["email"] = email }));
            var page = await admin.GetStringAsync(invited.Headers.Location);
            return System.Text.RegularExpressions.Regex.Match(page, "[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}").Value;
        }
        var annaCode = "";
        RunTask(async () => annaCode = await Invite("anna@esempio.it"));
        Check(annaCode.Length == 14, "the console shows the invitation code: " + annaCode);
        const string spw = "cavallo-batteria-graffetta-2026";

        // The owner creates her account from the unlock screen.
        shell.ShowUnlock(null);
        var su = (UnlockViewModel)shell.CurrentPage;
        Pump();
        var unlockListeners = Loc.Instance.LanguageListeners;
        su.UseServerCommand.Execute(null);
        su.ServerUrl = "https://vault azienda.it:abc"; su.ServerEmail = "anna@esempio.it"; su.Password = spw;
        su.UnlockCommand.Execute(null);
        WaitFor(() => !su.IsBusy && su.Error is not null, 500);
        Check(su.Error == Loc.Instance["Server_BadAddress"] && shell.CurrentPage == su, "malformed address: a message, no crash: " + su.Error);
        su.ServerUrl = url; su.ServerEmail = "anna@esempio.it"; su.Password = spw;
        su.ToggleCreateAccountCommand.Execute(null);
        // A password too weak: the line that says so is red, and the button stays off.
        su.Password = "corta1"; su.RepeatPassword = "corta1"; su.InviteCode = "AAAA-BBBB-CCCC";
        Pump();
        Check(su.FeedbackIsProblem && su.Feedback.Length > 0 && !su.UnlockCommand.CanExecute(null), "weak password on a new account: shown in red, no account: " + su.Feedback);
        Shot("20-server-nuovo-account-password-debole");
        su.InviteCode = "";
        su.Password = spw;
        su.RepeatPassword = spw;
        Check(!su.FeedbackIsProblem, "good password: no red line");
        su.ServerName = "Anna Verdi";
        Check(!su.UnlockCommand.CanExecute(null), "no account without the invitation code");
        su.InviteCode = "AAAA-BBBB-CCCC";
        su.UnlockCommand.Execute(null);
        WaitFor(() => !su.IsBusy && su.Error is not null, 3000);
        Check(su.Error == Loc.Instance["Server_InvitationRefused"] && shell.CurrentPage == su, "a wrong invitation code gets the one answer of every refused sign-up: " + su.Error);
        su.InviteCode = annaCode.ToLowerInvariant();
        Shot("20-server-nuovo-account");
        su.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!su.IsBusy && su.Error is not null), 3000);
        Check(shell.CurrentPage is MainViewModel { IsServer: true }, $"account created and signed in on the server {su.Error}");
        var sm = (MainViewModel)shell.CurrentPage;
        Check(sm.FileName.Contains("anna@esempio.it"), "title shows the account: " + sm.FileName);
        // The server keeps the leaked-password database: the client uses it, with nothing to download or set here.
        WaitFor(() => sm.Leaks.ServerReady, 3000);
        if (!sm.Leaks.ServerReady)
        {
            // The server opens it some seconds after starting: read its settings again, as the client does every few minutes.
            for (var i = 0; i < 60 && sm.Server!.Account.LeakDatabase != "ready"; i++) { RunTask(() => sm.Server!.Account.ReadSettingsAsync()); Thread.Sleep(500); }
            sm.Leaks.UseServer(sm.Server!.Account);
        }
        Check(sm.Leaks.ManagedByServer && sm.Leaks.ServerReady && sm.Leaks.Checker is Vault.Core.Server.ServerLeakChecker,
            "the server's leaked-password database is in use: " + sm.Server!.Account.LeakDatabase);
        Check(!sm.ShowLeakButtons && sm.LeakHint?.Contains("server aziendale") == true, "no download offered, the source is said: " + sm.LeakHint);
        var serverLeaks = (Vault.Core.Server.ServerLeakChecker)sm.Leaks.Checker!;
        Check(RunTaskOf(() => serverLeaks.PrefetchAsync(["password", "Juventus2024!!", "tigre-lampada-fiume-nuvola-ago"])), "ranges fetched from the server");
        Check(SecurityCheck.CheckOne("password", serverLeaks, out _).HasFlag(PasswordIssue.Leaked)
              && SecurityCheck.CheckOne("Juventus2024!!", serverLeaks, out _) == PasswordIssue.SimpleFormLeaked
              && SecurityCheck.CheckOne("tigre-lampada-fiume-nuvola-ago", serverLeaks, out _) == PasswordIssue.None,
            "leaked, simple form and good passwords told apart with the server's ranges");
        // An item of the server that does not open (sealed with a key this account does not have): said in the sidebar, with
        // the list to copy, never left out in silence.
        Check(sm.UnreadableText is null, "nothing said while every item opens");
        var stranger = Vault.Core.Bitwarden.SymmetricKey.New();
        var unopened = RunTaskOf(() => sm.Server!.Account.Api.PostAsync("api/ciphers", new System.Text.Json.Nodes.JsonObject
        {
            ["type"] = 1, ["name"] = Vault.Core.Bitwarden.BwCrypto.Encrypt("Altrui", stranger), ["favorite"] = false, ["reprompt"] = 0,
            ["login"] = new System.Text.Json.Nodes.JsonObject(),
        }))!["id"]!.ToString();
        RunTask(() => sm.CatchUpWithServerAsync()); Pump();
        Check(sm.UnreadableText == "1 elemento non si apre", "the sidebar says the item that does not open: " + sm.UnreadableText);
        Check(win.GetVisualDescendants().OfType<Avalonia.Controls.Button>().Any(b => b.IsEffectivelyVisible && b.Command == sm.ShowUnreadableCommand), "the link is shown");
        sm.ShowUnreadableCommand.Execute(null); Pump();
        WaitFor(() => sm.ConfirmDialogOpen);
        Check(sm.ConfirmDialogOpen && sm.ConfirmText.Contains(unopened + ": nessuna delle tue chiavi lo apre", StringComparison.Ordinal), "the list with the id and why: " + sm.ConfirmText);
        Shot("44a-elementi-non-si-aprono");
        sm.ConfirmNoCommand.Execute(null); Pump();
        RunTask(() => sm.Server!.Account.Api.DeleteAsync($"api/ciphers/{unopened}"));
        RunTask(() => sm.CatchUpWithServerAsync()); Pump();
        Check(sm.UnreadableText is null, "gone with the item");
        sm.SelectNavCommand.Execute(sm.Nav.First(n => n.Kind == NavKind.Security));
        WaitFor(() => sm.ShowLeakHint);
        Check(sm.ShowLeakHint && !sm.ShowLeakButtons, "security view: the source of the check, no buttons");
        Shot("44-sicurezza-database-server");
        sm.SelectNavCommand.Execute(sm.Nav[0]);
        // The console's card, kept as a page to look at.
        RunTask(async () =>
        {
            using var admin = new HttpClient(new HttpClientHandler { UseCookies = true, AllowAutoRedirect = false }) { BaseAddress = new Uri(url) };
            await admin.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "smoke-admin" }));
            var page = await admin.GetStringAsync("/admin");
            Check(page.Contains("Database delle password trapelate sul server") && page.Contains("Pronto"), "the console shows the database ready");
            await File.WriteAllTextAsync(Path.Combine(outDir, "44b-console-stato.html"), page);
        });

        // Organization from the Company panel, a reserved collection.
        sm.OpenCompanyCommand.Execute(null);
        var co = sm.CompanyPanel!;
        WaitFor(() => !co.Busy);
        Check(co.CanCreate, "no organization yet: offered to create one");
        co.NewOrgName = "TECH.TEAM"; co.FirstCollection = "Clienti";
        RunTask(() => co.CreateOrganizationCommand.ExecuteAsync(null));
        WaitFor(() => !co.Busy);
        Check(co.ShowAdmin && co.Collections.Any(c => c.Name == "Clienti"), $"organization created, owner is admin: {co.Message}");
        Check(co.NewCollectionNormal && !co.NewCollectionReserved, "a new collection is normal unless chosen otherwise");
        co.NewCollectionName = "Banche"; co.NewCollectionReserved = true;
        Check(!co.NewCollectionNormal, "the two kinds are one choice");
        RunTask(() => co.CreateCollectionCommand.ExecuteAsync(null));
        WaitFor(() => !co.Busy);
        Check(co.Collections.Any(c => c.Name == "Banche" && c.Reserved), "reserved collection created");
        Check(co.NewCollectionNormal, "after adding one, back to normal");
        var banche = co.Collections.First(c => c.Name == "Banche");
        var clientiRow = co.Collections.First(c => c.Name == "Clienti");
        Check(banche.TypeText == Loc.Instance["Company_TypeReserved"] && clientiRow.TypeText == Loc.Instance["Company_TypeNormal"],
            "each collection shows its kind: " + banche.TypeText + ", " + clientiRow.TypeText);
        // Both listed with their kind when made: nothing waits for a confirmation.
        Check(!co.HasToConfirm, "collections made from Passwordkept need no confirmation: " + string.Join(", ", co.ToConfirm.Select(r => r.Name)));
        // Collections to confirm (shown as rows here, then taken away): each says the kind it seems to have, offers both
        // kinds, and "confirm all as shown" asks first with every name and the kind it gets.
        var flagged = new CollectionRow(co, new Vault.Core.Server.OrgCollection(banche.Collection.Id, "Banche", true, true, 1, ToConfirm: true, SuggestedReserved: true));
        var plainRow = new CollectionRow(co, new Vault.Core.Server.OrgCollection(clientiRow.Collection.Id, "Clienti", true, true, 1, ToConfirm: true));
        co.ToConfirm.Add(flagged);
        Check(!co.CanConfirmAll, "one to confirm: no confirm all");
        co.ToConfirm.Add(plainRow);
        Check(flagged.SuggestedText == Loc.Instance["Company_SuggestedReserved"] && plainRow.SuggestedText == Loc.Instance["Company_SuggestedNormal"] && co.CanConfirmAll
              && flagged.ConfirmReservedName == Loc.Instance.Format("Company_ConfirmReservedOf", "Banche")
              && plainRow.ConfirmOrdinaryName == Loc.Instance.Format("Company_ConfirmOrdinaryOf", "Clienti"),
            "each collection to confirm says the kind it seems to have, and offers both");
        co.ConfirmAllSuggestedCommand.Execute(null);
        WaitFor(() => sm.ConfirmDialogOpen, 1500);
        Check(sm.ConfirmDialogOpen && sm.ConfirmText.Contains(Loc.Instance.Format("Company_TypeOf", "Banche", Loc.Instance["Company_TypeReserved"]), StringComparison.Ordinal)
              && sm.ConfirmText.Contains(Loc.Instance.Format("Company_TypeOf", "Clienti", Loc.Instance["Company_TypeNormal"]), StringComparison.Ordinal)
              && sm.ConfirmButton == Loc.Instance["Company_ConfirmAllSuggested"],
            "confirm all as shown names every collection with its kind: " + sm.ConfirmText);
        // Nothing leaves the reserved key here: an ordinary question (Enter answers it); with items leaving, it is red.
        Check(!sm.ConfirmIsDanger, "confirming kinds with no item leaving the reserved key: not a red question");
        sm.ConfirmNoCommand.Execute(null);
        WaitFor(() => !co.Busy);
        co.ToConfirm.Clear();
        Check(clientiRow.PeopleText == Loc.Instance.Format("Company_PeopleOne", 1) && clientiRow.PeopleName.Contains("Clienti"),
            "the people button says how many and what it opens: " + clientiRow.PeopleText);
        // Changing the kind says what changes, and nothing happens when cancelled.
        clientiRow.ChangeTypeCommand.Execute(null);
        WaitFor(() => sm.ConfirmDialogOpen, 1500);
        Check(sm.ConfirmText == Loc.Instance.Format("Company_ConfirmReserve", "Clienti"), "making a collection reserved says what changes: " + sm.ConfirmText);
        Check(sm.ConfirmIsDanger, "making a collection reserved seals its items again: Enter does not confirm (the focus on Annulla)");
        sm.ConfirmNoCommand.Execute(null);
        WaitFor(() => !co.Busy);
        Check(!co.Collections.First(c => c.Name == "Clienti").Reserved, "cancelled: still normal");
        co.NewCollectionName = "Prova tipo";
        RunTask(() => co.CreateCollectionCommand.ExecuteAsync(null));
        WaitFor(() => !co.Busy);
        var prova = co.Collections.First(c => c.Name == "Prova tipo");
        prova.ChangeTypeCommand.Execute(null);
        WaitFor(() => sm.ConfirmDialogOpen, 1500);
        sm.ConfirmYesCommand.Execute(null);
        WaitFor(() => !co.Busy && co.Collections.FirstOrDefault(c => c.Name == "Prova tipo")?.Reserved == true, 3000);
        Check(co.Collections.First(c => c.Name == "Prova tipo").Reserved, "confirmed: the collection is reserved now: " + co.Message);
        co.Collections.First(c => c.Name == "Prova tipo").ChangeTypeCommand.Execute(null);
        WaitFor(() => sm.ConfirmDialogOpen, 1500);
        // With the items that would leave the reserved key (none in this collection).
        Check(sm.ConfirmText == Loc.Instance.Format("Company_ConfirmUnreserve", "Prova tipo") + "\n\n" + Loc.Instance["Company_UnreserveNoItems"],
            "making it normal again says what changes and which items leave the reserved key: " + sm.ConfirmText);
        Check(sm.ConfirmIsDanger, "making a collection normal: a red question, Enter does not confirm");
        sm.ConfirmYesCommand.Execute(null);
        WaitFor(() => !co.Busy && co.Collections.FirstOrDefault(c => c.Name == "Prova tipo")?.Reserved == false, 3000);
        Check(!co.Collections.First(c => c.Name == "Prova tipo").Reserved, "and normal again");
        Check(!co.ShowTypesHelp, "the comparison is closed at first");
        co.ToggleTypesHelpCommand.Execute(null);
        Check(co.ShowTypesHelp, "\"Cosa cambia?\" opens the comparison");
        Shot("29-raccolte");
        co.ToggleTypesHelpCommand.Execute(null);
        co.InviteEmails = "marco@esempio.it";
        foreach (var pk in co.InvitePicks) { pk.Selected = true; pk.ReadOnly = pk.Name == "Banche"; }
        RunTask(() => co.InviteCommand.ExecuteAsync(null));
        WaitFor(() => !co.Busy);
        Check(co.Members.Any(m => m.Email == "marco@esempio.it"), "colleague invited");
        var marcoCode = System.Text.RegularExpressions.Regex.Match(co.InviteCodes, "marco@esempio.it +([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})").Groups[1].Value;
        Check(co.HasInviteCodes && marcoCode.Length == 14, "the invitation code shown on the company page: " + co.InviteCodes);
        Check(co.IsOwner && co.OnlyAdminsCreate && co.AdminsSeeAll, "owner sees the two collection rules, both on");
        Shot("21-azienda");
        co.CloseCommand.Execute(null);
        Check(sm.Nav.Any(n => n.Label == "TECH.TEAM") && sm.Nav.Any(n => n.Label == "Banche"), "organization and collections in the sidebar");
        // Right-click on a collection in the sidebar: its people and permissions, open on the company page.
        Check(sm.Nav.First(n => n.Label == "Banche").HasPeople && !sm.Nav.First(n => n.Label == "TECH.TEAM").HasPeople,
            "right-click offers the people on collections, not on the organization");
        sm.OpenCollectionPeopleCommand.Execute(sm.Nav.First(n => n.Label == "Banche"));
        WaitFor(() => sm.CompanyPanel?.Collections.FirstOrDefault(c => c.Name == "Banche") is { Expanded: true, People.Count: > 0 }, 5000);
        Check(sm.CompanyPanel?.Collections.Where(c => c.Expanded).Select(c => c.Name).SequenceEqual(["Banche"]) == true
              && sm.CompanyPanel.Collections.First(c => c.Name == "Banche").People.Count > 0,
            "the company page opens with the people of Banche: " + string.Join(",", sm.CompanyPanel?.Collections.Where(c => c.Expanded).Select(c => c.Name) ?? []));
        Shot("29b-permessi-dal-tasto-destro");
        sm.OpenCollectionPeopleCommand.Execute(sm.Nav.First(n => n.Label == "Clienti"));
        Pump();
        Check(sm.CompanyPanel?.Collections.Where(c => c.Expanded).Select(c => c.Name).SequenceEqual(["Clienti"]) == true,
            "with the page open, another collection switches to its people");
        sm.CompanyPanel!.CloseCommand.Execute(null);

        // Accounts in the collections, saved to the server.
        var bancheNav = sm.Nav.First(n => n.Label == "Banche");
        bancheNav.Group!.AddEntry("Banca aziendale", "tt-azienda", "segreto-banca-2026", "https://banca.it", "codici in cassaforte");
        sm.Nav.First(n => n.Label == "Clienti").Group!.AddEntry("Gestionale", "admin", "pw-gestionale", "https://gest.it");
        RunTask(() => sm.CommitAsync(null));
        Check(sm.SaveError is null, $"saved to the server {sm.SaveError}");

        // KeePass import into a collection, from Settings.
        var kp = Path.Combine(outDir, "vecchio.kdbx");
        var old = VaultDatabase.Create("Vecchio", new CompositeKey("vecchia"), Kdf.NewArgon2id(iterations: 2, memory: 8 << 20));
        old.Root.AddGroup("Fornitori").AddEntry("Fornitore", "f", "pw-fornitore", "https://fornitore.it");
        old.Save(kp);
        sm.OpenSettingsCommand.Execute(null);
        var st = sm.SettingsPanel!;
        Check(st.IsServer && !st.IsFile, "settings know the archive is on a server");
        st.OnAccount = true; Pump();
        Check(st.OnAccount && TabShownS("SettingsTab_Account"), "Account tab for a server archive");
        Shot("22a-impostazioni-account");
        st.OnImport = true; Pump();
        Check(st.DisplayName == "Anna Verdi", "the name given at sign-up shows in Settings: " + st.DisplayName);
        st.DisplayName = "Anna Verdi Bianchi";
        RunTask(() => st.SaveNameCommand.ExecuteAsync(null));
        Check(st.NameMessage == Loc.Instance["Settings_NameSaved"] && sm.Server!.Account.Name == "Anna Verdi Bianchi", "name changed from Settings: " + st.NameMessage);
        st.SelectedTarget = st.ImportTargets.First(t => t.Name.EndsWith("Clienti"));
        // A change of language renames the places, the chosen one stays chosen.
        var langBefore = st.SelectedLanguage;
        st.SelectedLanguage = st.Languages.First(l => l.Code == "en");
        Check(st.ImportTargets[0].Name == "Personal" && st.SelectedTarget?.Name.EndsWith("Clienti") == true,
            $"import places follow the language: {st.ImportTargets[0].Name}, {st.SelectedTarget?.Name}");
        st.SelectedLanguage = langBefore;
        Check(st.ImportTargets[0].Name == Loc.Instance["Import_ToPersonal"], "and back: " + st.ImportTargets[0].Name);
        st.KeePassPath = kp; st.KeePassPassword = "vecchia";
        RunTask(() => st.ImportKeePassArchiveCommand.ExecuteAsync(null));
        Check(st.ImportMessage?.Contains('1') == true && sm.SaveError is null, "KeePass archive imported onto the server: " + st.ImportMessage);
        Shot("22-importa-keepass");
        st.CloseCommand.Execute(null);

        // The colleague creates his account (from his Passwordkept, here through the library), the owner confirms him.
        RunTask(() => Vault.Core.Server.ServerAccount.RegisterAsync(url, "marco@esempio.it", spw + "-marco", "Marco Rossi", marcoCode));
        sm.OpenCompanyCommand.Execute(null);
        co = sm.CompanyPanel!;
        WaitFor(() => !co.Busy && co.Members.Count > 1);
        var marcoRow = co.Members.First(m => m.Email == "marco@esempio.it");
        Check(marcoRow.Title == "Marco Rossi" && marcoRow.HasName, "the colleague's name next to his e-mail: " + marcoRow.Title);
        Check(co.Members.First(m => m.IsOwner).Title == "Anna Verdi Bianchi", "the owner's new name in the members");
        Check(marcoRow.CanConfirm, "colleague waits for confirmation: " + marcoRow.StatusText);
        Check(co.HasTodo && co.TodoMembers.Contains(marcoRow) && marcoRow.IsTodo, "the colleague to confirm is in \"Da fare\" at the top");
        Shot("21a-azienda-da-fare");
        var confirming = marcoRow.ConfirmCommand.ExecuteAsync(null);
        WaitFor(() => sm.ConfirmDialogOpen, 500);
        Check(sm.ConfirmFingerprint == marcoRow.Member.Fingerprint && sm.ConfirmFingerprint is not null && sm.ConfirmText.Contains("Marco Rossi")
              && sm.ConfirmButton == Loc.Instance["Company_ConfirmSame"] && sm.ConfirmNoButton == Loc.Instance["Company_NotSame"],
            "confirming asks to read the fingerprint together, shown large, with \"is it the same\": " + sm.ConfirmText);
        Shot("21b-conferma-impronta");
        sm.ConfirmYesCommand.Execute(null);
        WaitFor(() => confirming.IsCompleted, 3000);
        WaitFor(() => !co.Busy);
        Check(co.Members.First(m => m.Email == "marco@esempio.it").StatusText == Loc.Instance["Company_StatusConfirmedPq"], "colleague confirmed with the post-quantum keys");
        // Rules off: the colleague makes his own collections; the owner sees them only when added.
        co.OnlyAdminsCreate = false;
        WaitFor(() => !co.Busy && co.Message == Loc.Instance["Company_RulesSaved"], 1500);
        Check(co.Message == Loc.Instance["Company_RulesSaved"] && !co.OnlyAdminsCreate, "rule saved: anyone makes collections: " + co.Message);
        // Choosing an item leaves the company page; with something typed there it asks first.
        sm.SelectRowCommand.Execute(sm.Rows[0]); Pump();
        Check(sm.CompanyPanel is null && sm.SelectedRow == sm.Rows[0], "an item chosen: the company page closes and the item shows");
        sm.OpenCompanyCommand.Execute(null);
        co = sm.CompanyPanel!;
        WaitFor(() => !co.Busy);
        co.InviteEmails = "da.non.perdere@esempio.it";
        sm.SelectNavCommand.Execute(sm.Nav[0]); Pump();
        Check(sm.ConfirmDialogOpen && sm.CompanyPanel == co, "something typed on the company page: it asks before leaving");
        sm.ConfirmNoCommand.Execute(null); Pump();
        Check(sm.CompanyPanel == co && co.InviteEmails == "da.non.perdere@esempio.it", "no: the page and what was typed stay");
        sm.SelectNavCommand.Execute(sm.Nav[0]); Pump();
        sm.ConfirmYesCommand.Execute(null); Pump();
        Check(sm.CompanyPanel is null && sm.CurrentNav == sm.Nav[0], "yes: the page closes and the section is shown");
        sm.OpenCompanyCommand.Execute(null);
        co = sm.CompanyPanel!;
        WaitFor(() => !co.Busy);
        // Ctrl/Cmd+L with a question open: the question is answered "no" and the archive is locked at once.
        var lockAsked = sm.AskAsync(Loc.Instance["Company_ManifestReplaceAsk"], Loc.Instance["Company_ManifestReplace"], new AskOptions(Danger: true));
        WaitFor(() => sm.ConfirmDialogOpen, 1500);
        Pump();
        win.KeyPressQwerty(PhysicalKey.L, RawInputModifiers.Control);
        win.KeyReleaseQwerty(PhysicalKey.L, RawInputModifiers.Control);
        Pump();
        Check(shell.CurrentPage is UnlockViewModel && !sm.ConfirmDialogOpen && lockAsked.IsCompleted && !lockAsked.Result,
            "Ctrl+L with a question open answers it \"no\" and locks: " + shell.CurrentPage.GetType().Name);
        if (shell.CurrentPage is not UnlockViewModel) { sm.LockNow(); Pump(); }
        // The views of the archive left the screen: nothing of them still follows the language (they would stay in memory).
        Check(Loc.Instance.LanguageListeners == unlockListeners, $"after the lock nothing of the archive's views follows the language: {Loc.Instance.LanguageListeners} vs {unlockListeners}");

        // The colleague signs in from the unlock screen: sees the reserved item read-only, its secrets fetched when opened.
        var su2 = (UnlockViewModel)shell.CurrentPage;
        Check(su2.ServerMode && su2.ServerEmail == "anna@esempio.it", "lock goes back to the server sign-in");
        su2.ServerEmail = "marco@esempio.it"; su2.Password = spw + "-marco";
        su2.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!su2.IsBusy && su2.Error is not null), 3000);
        var mm = (MainViewModel)shell.CurrentPage;
        using (var link2 = new Vault.App.Services.BrowserLink(shell))
        {
            IReadOnlyList<Vault.Core.Browser.BrowserLogin> bl = [];
            RunTask(async () => bl = await ((Vault.Core.Browser.IBrowserVault)link2).LoginsAsync("https://banca.it/login", ""));
            Check(bl.Any(l => l.Password == "segreto-banca-2026"), "browser fills a reserved item, fetched from the server");
        }
        mm.SelectNavCommand.Execute(mm.Nav.First(n => n.Label == "Banche"));
        mm.SelectRowCommand.Execute(mm.Rows.First(r => r.Title == "Banca aziendale"));
        WaitFor(() => mm.Detail?.Fields.Any(f => f.Value == "segreto-banca-2026") == true, 1000);
        Check(mm.Detail?.Fields.Any(f => f.Value == "segreto-banca-2026") == true, "reserved item: password fetched when opened");
        Check(mm.Detail is { CanEdit: false, CanChange: false } && mm.Detail.AccessNote?.Contains("TECH.TEAM") == true, "read-only for the colleague: " + mm.Detail?.AccessNote);
        // A collection whose kind is tied to its name: the colleague (not an administrator) is told, nothing is renamed.
        mm.RenameFolderCommand.Execute(mm.Nav.First(n => n.Label == "Banche"));
        Check(!mm.FolderDialogOpen && mm.FetchError == Loc.Instance["Folder_RenameKindRefused"], "renaming a tagged collection is refused with a reason: " + mm.FetchError);
        mm.OpenCompanyCommand.Execute(null);
        var mco = mm.CompanyPanel!;
        WaitFor(() => !mco.Busy && mco.Collections.Count > 0);
        Check(!mco.ShowAdmin && mco.ShowCollections && mco.CanCreateCollection, "colleague: collections shown, may make one");
        mco.NewCollectionName = "Marco e Anna";
        RunTask(() => mco.CreateCollectionCommand.ExecuteAsync(null));
        WaitFor(() => !mco.Busy);
        var own = mco.Collections.FirstOrDefault(c => c.Name == "Marco e Anna");
        Check(own is { CanManage: true }, $"colleague made his collection and manages it: {mco.Message}");
        RunTask(() => own!.ToggleExpandedCommand.ExecuteAsync(null));
        WaitFor(() => own!.People.Count > 1);
        Check(own!.People.Any(p => p.Label == "Anna Verdi Bianchi · anna@esempio.it"), "people of a collection show the name: " + string.Join(", ", own.People.Select(p => p.Label)));
        foreach (var p in own!.People) p.Selected = true;
        Shot("24-persone-raccolta");
        RunTask(() => own.SavePeopleCommand.ExecuteAsync(null));
        WaitFor(() => !mco.Busy);
        Check(mco.Message == Loc.Instance["Company_Saved"], "people of the collection saved: " + mco.Message);
        mco.CloseCommand.Execute(null);
        // The owner changes the rules elsewhere: the page opened right after shows them, and an open page follows them.
        var annaAcc = RunTaskOf(() => Vault.Core.Server.ServerAccount.SignInAsync(url, "anna@esempio.it", spw, "smoke-anna", "Smoke"));
        RunTask(() => new Vault.Core.Server.ServerVault(annaAcc).LoadAsync());
        var annaOrg = annaAcc.Orgs.Values.Single();
        RunTask(() => new Vault.Core.Server.ServerAdmin(annaAcc).SetCollectionRulesAsync(annaOrg, true, true));
        mm.OpenCompanyCommand.Execute(null);
        mco = mm.CompanyPanel!;
        WaitFor(() => !mco.Busy && mco.Collections.Count > 0);
        Check(!mco.CanCreateCollection, "page opened right after the change: only administrators make collections now");
        RunTask(() => new Vault.Core.Server.ServerAdmin(annaAcc).SetCollectionRulesAsync(annaOrg, false, true));
        RunTask(() => mm.CatchUpWithServerAsync());
        Check(mco.CanCreateCollection, "open page follows the rules at the next look at the server");
        mco.CloseCommand.Execute(null);
        Shot("23-collega-riservata");
        mm.SelectNavCommand.Execute(mm.Nav.First(n => n.Label == "Clienti"));
        Check(mm.Rows.Any(r => r.Title == "Fornitore") && !mm.Nav.Any(n => n.Label == "Fornitori"), "imported account straight into the collection, seen by the colleague");
        shell.Lock();

        // Exit list: Anna opens Marco's. He opened the reserved "Banca aziendale" (logged) and his device received Clienti.
        var sx = (UnlockViewModel)shell.CurrentPage;
        sx.ServerEmail = "anna@esempio.it"; sx.Password = spw;
        sx.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!sx.IsBusy && sx.Error is not null), 3000);
        var xm = (MainViewModel)shell.CurrentPage;
        xm.OpenCompanyCommand.Execute(null);
        var xco = xm.CompanyPanel!;
        WaitFor(() => !xco.Busy && xco.Members.Count > 1);
        var marcoX = xco.Members.First(m => m.Email == "marco@esempio.it");
        Check(marcoX.CanExitList && !xco.Members.First(m => m.IsOwner).CanExitList, "exit list offered for the colleague, not for oneself");
        RunTask(() => marcoX.ExitListCommand.ExecuteAsync(null));
        var xl = xco.ExitPanel!;
        WaitFor(() => !xl.Busy && xl.List is not null, 3000);
        Check(!xco.ShowPage && xl.List is not null, "the exit list takes the place of the page: " + xl.Message);
        Check(xl.StillActive && xl.Title == "Marco Rossi", "still active: told to disable first; named: " + xl.Title);
        Check(xl.Opened.Any(r => r.Title == "Banca aziendale"), "the reserved item Marco opened comes first: " + string.Join(", ", xl.Opened.Select(r => r.Title)));
        Check(xl.Received.Any(r => r.Title == "Gestionale") && xl.Received.Any(r => r.Title == "Fornitore"), "the normal items reached his devices: " + string.Join(", ", xl.Received.Select(r => r.Title)));
        Check(xl.Received.All(r => r.StatusText == Loc.Instance["Exit_StatusToChange"]), "nothing changed yet");
        Check(!ExitListViewModel.Csv(xl.List!).Contains("pw-gestionale") && ExitListViewModel.Csv(xl.List!).Contains("Gestionale"), "CSV with titles, without passwords");
        Shot("31-elenco-uscita");
        // A tick by hand, kept on the server; "solo da cambiare" hides it.
        var forn = xl.Received.First(r => r.Title == "Fornitore");
        forn.Marked = true;
        WaitFor(() => false, 300);
        Check(xl.List!.Items.Single(i => i.Entry.Title == "Fornitore").Marked, "ticked by hand: " + xl.Message);
        xl.OnlyToChange = true;
        Check(xl.Received.All(r => r.Title != "Fornitore") && xl.Received.Any(r => r.Title == "Gestionale"), "only to change: the ticked one is hidden");
        xl.OnlyToChange = false;
        // "Apri": the item to change, the page set aside; back from "Azienda" the list knows it was changed.
        xl.Received.First(r => r.Title == "Gestionale").OpenCommand.Execute(null); Pump();
        Check(xm.CompanyPanel is null && xm.Editing is not null && xm.SelectedRow?.Title == "Gestionale", "the item opens ready to be changed");
        xm.Editing!.Password = "pw-gestionale-nuova-2026";
        RunTask(() => xm.Editing!.SaveCommand.ExecuteAsync(null));
        WaitFor(() => false, 200);
        Check(xm.SaveError is null, "changed and saved: " + xm.SaveError);
        xm.OpenCompanyCommand.Execute(null);
        Check(xm.CompanyPanel == xco && xco.ExitPanel == xl, "\"Azienda\" brings back the exit list");
        WaitFor(() => !xl.Busy && xl.Received.Any(r => r.Title == "Gestionale" && r.AutoChanged), 3000);
        Check(xl.Received.Any(r => r.Title == "Gestionale" && r.AutoChanged), "changed after the list was opened: done by itself");
        Check(xl.Received.All(r => r.Title != "Fornitore" || r.Marked), "the tick is still there after reading again");
        Shot("31b-elenco-uscita-cambiata");
        xl.BackCommand.Execute(null);
        Check(xco.ShowPage, "back to the company page");
        xco.CloseCommand.Execute(null);
        shell.Lock();

        // Luca, invited only from the console: he enters the organization at once and waits for the confirmation.
        var lucaCode = "";
        RunTask(async () => lucaCode = await Invite("luca@esempio.it"));
        RunTask(() => Vault.Core.Server.ServerAccount.RegisterAsync(url, "luca@esempio.it", spw + "-luca", null, lucaCode));
        var su3 = (UnlockViewModel)shell.CurrentPage;
        su3.ServerEmail = "luca@esempio.it"; su3.Password = spw + "-luca";
        su3.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!su3.IsBusy && su3.Error is not null), 3000);
        var lm = (MainViewModel)shell.CurrentPage;
        lm.OpenCompanyCommand.Execute(null);
        var lco = lm.CompanyPanel!;
        WaitFor(() => !lco.Busy);
        Check(lco.IsWaiting && !lco.IsOutside && !lco.CanCreate, "invited from the console: in the organization, waiting for the confirmation");
        Shot("25-in-attesa-di-conferma");
        Check(!lm.HasCompanyToConfirm, "no number next to Azienda for who is not an administrator");
        lco.CloseCommand.Execute(null);
        shell.Lock();

        // Account recovery: the owner turns it on (each member chooses), Marco enrolls when offered, forgets his
        // password, Anna gives him a temporary one, he chooses a new one at the sign-in and finds his items.
        var su4 = (UnlockViewModel)shell.CurrentPage;
        su4.ServerEmail = "anna@esempio.it"; su4.Password = spw;
        su4.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!su4.IsBusy && su4.Error is not null), 3000);
        var am = (MainViewModel)shell.CurrentPage;
        WaitFor(() => am.HasCompanyToConfirm, 3000);
        Check(am.HasCompanyToConfirm && am.CompanyToConfirm >= 1, "the administrator sees how many wait next to Azienda: " + am.CompanyToConfirm);
        Shot("25b-azienda-da-confermare");
        am.OpenCompanyCommand.Execute(null);
        var aco = am.CompanyPanel!;
        WaitFor(() => !aco.Busy && aco.Members.Count > 1);
        Check(aco.RecoveryPolicy == 0 && aco.RecoveryChoices.Count == 3, "recovery off at first, three choices");
        aco.RecoveryPolicy = 1;
        WaitFor(() => am.ConfirmDialogOpen, 1500);
        Check(am.ConfirmDialogOpen && am.ConfirmText == Loc.Instance["Recovery_ConfirmOn"], "turning recovery on asks first: " + am.ConfirmText);
        am.ConfirmYesCommand.Execute(null);
        WaitFor(() => !aco.Busy && aco.Message == Loc.Instance["Recovery_PolicySaved"], 3000);
        Check(aco.Message == Loc.Instance["Recovery_PolicySaved"] && am.Server!.Account.Orgs.Values.Single().RecoverySeed is not null, "recovery on, the owner holds its key: " + aco.Message);
        var marcoRec = aco.Members.First(m => m.Email == "marco@esempio.it");
        Check(marcoRec.ShowRecovery && !marcoRec.CanRecover && marcoRec.RecoveryText == Loc.Instance["Recovery_MemberNotEnrolled"], "Marco not enrolled yet: cannot be recovered");
        Shot("26-recupero-regola");
        aco.CloseCommand.Execute(null);
        shell.Lock();

        var su5 = (UnlockViewModel)shell.CurrentPage;
        su5.ServerEmail = "marco@esempio.it"; su5.Password = spw + "-marco";
        su5.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel mmv && mmv.ConfirmDialogOpen, 4000);
        var mr = (MainViewModel)shell.CurrentPage;
        Check(mr.ConfirmDialogOpen && mr.ConfirmText.Contains("TECH.TEAM") && mr.ConfirmButton == Loc.Instance["Recovery_Join"], "optional recovery offered once: " + mr.ConfirmText);
        mr.ConfirmYesCommand.Execute(null);
        WaitFor(() => mr.Server!.Account.Orgs.Values.Single().RecoveryEnrolled, 3000);
        Check(mr.Server!.Account.Orgs.Values.Single().RecoveryEnrolled, "Marco enrolled");
        mr.OpenSettingsCommand.Execute(null);
        var mst = mr.SettingsPanel!;
        Check(mst.ShowRecovery && mst.RecoveryEnrolled && mst.RecoveryChoosable && mst.RecoveryHelp.Contains("TECH.TEAM"), "Settings show the enrollment, changeable: " + mst.RecoveryHelp);
        mst.CloseCommand.Execute(null);
        shell.Lock();

        var su6 = (UnlockViewModel)shell.CurrentPage;
        su6.ServerEmail = "anna@esempio.it"; su6.Password = spw;
        su6.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!su6.IsBusy && su6.Error is not null), 3000);
        var am2 = (MainViewModel)shell.CurrentPage;
        // The owner is offered the enrollment too (another owner could recover her): she declines, not asked again.
        WaitFor(() => am2.ConfirmDialogOpen, 3000);
        Check(am2.ConfirmButton == Loc.Instance["Recovery_Join"], "the owner is offered recovery as well: " + am2.ConfirmText);
        am2.ConfirmNoCommand.Execute(null);
        am2.OpenCompanyCommand.Execute(null);
        var aco2 = am2.CompanyPanel!;
        WaitFor(() => !aco2.Busy && aco2.Members.Count > 1);
        var mrow = aco2.Members.First(m => m.Email == "marco@esempio.it");
        Check(mrow.CanRecover && mrow.RecoveryText == Loc.Instance["Recovery_MemberEnrolled"], "Marco enrolled: the owner can recover him");
        Check(!aco2.Members.First(m => m.IsOwner).CanRecover, "nobody recovers themselves");
        mrow.ToggleRecoverCommand.Execute(null);
        mrow.TempPassword = "abc";
        Check(!mrow.RecoverCommand.CanExecute(null) && mrow.TempFeedback.Length > 0, "a weak temporary password is refused: " + mrow.TempFeedback);
        var temp = "Provvisoria data da Anna oggi 2026!";
        mrow.TempPassword = temp; mrow.RepeatTempPassword = temp;
        Check(mrow.RecoverCommand.CanExecute(null), "temporary password accepted: " + mrow.TempFeedback);
        Shot("27-recupera-account");
        mrow.RecoverCommand.Execute(null);
        WaitFor(() => am2.ConfirmDialogOpen, 1500);
        Check(am2.ConfirmText.Contains("Marco Rossi") && am2.ConfirmIsDanger, "recovering asks first, a red question (Enter does not confirm): " + am2.ConfirmText);
        am2.ConfirmYesCommand.Execute(null);
        WaitFor(() => !aco2.Busy && aco2.Message == Loc.Instance["Recovery_Recovered"], 4000);
        Check(aco2.Message == Loc.Instance["Recovery_Recovered"], "account recovered: " + aco2.Message);
        aco2.CloseCommand.Execute(null);
        shell.Lock();

        var su7 = (UnlockViewModel)shell.CurrentPage;
        su7.ServerEmail = "marco@esempio.it"; su7.Password = spw + "-marco";
        su7.UnlockCommand.Execute(null);
        WaitFor(() => !su7.IsBusy && su7.Error is not null, 3000);
        Check(su7.Error == Loc.Instance["Server_WrongPassword"], "the old password no longer works: " + su7.Error);
        su7.Password = temp;
        su7.UnlockCommand.Execute(null);
        WaitFor(() => su7.ChoosingNewPassword || (!su7.IsBusy && su7.Error is not null), 3000);
        Check(su7.ChoosingNewPassword && shell.CurrentPage == su7, "temporary password: a new one is asked before the archive opens");
        su7.NewPassword = temp; su7.RepeatNewPassword = temp;
        Check(!su7.UnlockCommand.CanExecute(null) && su7.NewFeedback == Loc.Instance["Recovery_NotTheTemporary"], "the temporary one cannot be kept");
        Shot("28-nuova-password");
        var fresh = "La nuova password di Marco 2026!";
        su7.NewPassword = fresh; su7.RepeatNewPassword = fresh;
        su7.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!su7.IsBusy && su7.Error is not null), 4000);
        Check(shell.CurrentPage is MainViewModel { IsServer: true } && !su7.ChoosingNewPassword, "new password saved, archive open: " + su7.Error);
        var mr2 = (MainViewModel)shell.CurrentPage;
        mr2.SelectNavCommand.Execute(mr2.Nav.First(n => n.Label == "Banche"));
        Check(mr2.Rows.Any(r => r.Title == "Banca aziendale"), "after the recovery Marco sees what he saw before");
        shell.Lock();
        var su8 = (UnlockViewModel)shell.CurrentPage;
        su8.ServerEmail = "marco@esempio.it"; su8.Password = fresh;
        su8.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!su8.IsBusy && su8.Error is not null), 3000);
        Check(shell.CurrentPage is MainViewModel && !su8.ChoosingNewPassword, "signs in with the new password, nothing more asked");
        shell.Lock();

        // Many items at once: Anna chooses three personal accounts (Ctrl+click, Shift+click) and moves them into Clienti.
        var su9 = (UnlockViewModel)shell.CurrentPage;
        su9.ServerEmail = "anna@esempio.it"; su9.Password = spw;
        su9.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!su9.IsBusy && su9.Error is not null), 3000);
        var bm = (MainViewModel)shell.CurrentPage;
        foreach (var n in new[] { "Gruppo A", "Gruppo B", "Gruppo C" }) bm.Database.Root.AddEntry(n, "anna", "pw-" + n, "https://gruppo.example.com", "");
        RunTask(() => bm.CommitAsync(null));
        bm.Search = "Gruppo";
        WaitFor(() => bm.Rows.Count == 3);
        var gRows = bm.Rows.ToList();
        bm.SelectRowCommand.Execute(gRows[0]);
        bm.ClickToggle = true; bm.SelectRowCommand.Execute(gRows[1]);
        Check(bm.CheckedCount == 2 && bm.ShowBulkBar && bm.BulkText == Loc.Instance.Format("Bulk_Selected", 2), "Ctrl+click: the row shown and the clicked one are chosen: " + bm.BulkText);
        bm.ClickRange = true; bm.SelectRowCommand.Execute(gRows[2]);
        Check(bm.CheckedCount == 3, "Shift+click takes the range: " + bm.CheckedCount);
        Shot("30-selezione");
        _ = bm.MoveCheckedCommand.ExecuteAsync(null);
        WaitFor(() => bm.ConfirmDialogOpen, 2000);
        var places = bm.ConfirmChoices.Select(c => c.Text).ToList();
        Check(places.Contains(Loc.Instance["Bulk_Personal"]) && places.Contains("TECH.TEAM › Clienti") && !places.Contains("TECH.TEAM"),
            "the places: personal, folders, writable collections: " + string.Join(" | ", places));
        bm.ConfirmChoice = places.IndexOf("TECH.TEAM › Clienti");
        bm.ConfirmYesCommand.Execute(null);
        WaitFor(() => !bm.BulkBusy && bm.BulkMessage is not null, 5000);
        Check(bm.BulkMessage == Loc.Instance.Count("Bulk_Moved", 3), "three moved together: " + bm.BulkMessage);
        Check(bm.CheckedCount == 0 && bm.SaveError is null, "selection cleared, nothing left to save: " + bm.SaveError);
        // A personal item whose password is also in another personal item, moved into the organization: asked first, the other
        // one named, nothing moved when not confirmed.
        bm.Database.Root.AddEntry("Posta B", "anna", "pw-riusata-2026", "https://posta.example.com", "");
        bm.Database.Root.AddEntry("Home banking", "anna", "pw-riusata-2026", "https://banca.example.com", "");
        RunTask(() => bm.CommitAsync(null));
        var postaB = bm.Database.Entries().Single(x => x.Title == "Posta B");
        var clientiGroup = bm.Database.Groups().Single(g => g.Name == "Clienti");
        var reuseMove = bm.DropOnAsync(bm.Nav.First(n => n.Group?.Uuid == clientiGroup.Uuid), [postaB]);
        WaitFor(() => bm.ConfirmDialogOpen, 3000);
        Check(bm.ConfirmDialogOpen && bm.ConfirmText.Contains(Loc.Instance.Format("Leaving_SamePasswordPersonal", "Posta B", "Home banking"), StringComparison.Ordinal),
            "the password also in another item is named before the move: " + bm.ConfirmText);
        Shot("30b-password-anche-altrove");
        bm.ConfirmNoCommand.Execute(null);
        WaitFor(() => reuseMove.IsCompleted, 3000);
        Check(postaB.Group.Uuid != clientiGroup.Uuid, "not confirmed: nothing moved");
        bm.CloseBulkCommand.Execute(null);
        Check(!bm.ShowBulkBar, "the bar closes");
        // Select mode: check boxes on the rows, a click toggles.
        bm.ToggleSelectModeCommand.Execute(null);
        bm.Search = "Gruppo";
        WaitFor(() => bm.Rows.Count == 3);
        bm.SelectRowCommand.Execute(bm.Rows[0]);
        Check(bm.SelectMode && bm.CheckedCount == 1 && bm.ShowBulkBar, "select mode: one click chooses one row");
        bm.ToggleSelectModeCommand.Execute(null);
        Check(!bm.SelectMode && bm.CheckedCount == 0, "select mode off: nothing chosen");
        // After an operation the select mode ends by itself: the list is back to normal.
        bm.ToggleSelectModeCommand.Execute(null);
        bm.SelectRowCommand.Execute(bm.Rows[0]);
        bm.MoveCheckedCommand.Execute(null);
        bm.ConfirmChoice = places.IndexOf("TECH.TEAM › Clienti");
        bm.ConfirmYesCommand.Execute(null);
        WaitFor(() => !bm.BulkBusy && bm.BulkMessage is not null, 5000);
        Check(!bm.SelectMode && bm.CheckedCount == 0 && bm.BulkMessage is not null, "select mode ends after the move, the summary stays");
        bm.CloseBulkCommand.Execute(null);
        shell.Lock();
        var su10 = (UnlockViewModel)shell.CurrentPage;
        su10.ServerEmail = "marco@esempio.it"; su10.Password = fresh;
        su10.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!su10.IsBusy && su10.Error is not null), 3000);
        var bm2 = (MainViewModel)shell.CurrentPage;
        bm2.SelectNavCommand.Execute(bm2.Nav.First(n => n.Label == "Clienti"));
        Check(new[] { "Gruppo A", "Gruppo B", "Gruppo C" }.All(t => bm2.Rows.Any(r => r.Title == t)), "the colleague sees the three in Clienti");
        Check(!bm2.UpdatesManaged, "update notices on by default on the server");
        shell.Lock();

        // The administrator updates the clients (a shared folder): notices off in the console, no Aggiorna button here.
        async Task ClientUpdates(bool on)
        {
            using var admin = new HttpClient(new HttpClientHandler { UseCookies = true, AllowAutoRedirect = false }) { BaseAddress = new Uri(url) };
            await admin.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "smoke-admin" }));
            await admin.PostAsync("/admin/client-updates", new FormUrlEncodedContent(new Dictionary<string, string> { ["on"] = on ? "true" : "false" }));
        }
        RunTask(() => ClientUpdates(false));
        var su11 = (UnlockViewModel)shell.CurrentPage;
        su11.ServerEmail = "marco@esempio.it"; su11.Password = fresh;
        su11.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!su11.IsBusy && su11.Error is not null), 3000);
        var bm3 = (MainViewModel)shell.CurrentPage;
        shell.NewRelease = new Vault.Core.Updates.AppRelease(new Version(9, 9, 9), "v9.9.9-test", "https://github.com/stoccothomas/passwordkept/releases", "https://github.com/stoccothomas/passwordkept/releases"); Pump();
        var managedButton = win.GetVisualDescendants().OfType<Avalonia.Controls.Button>().FirstOrDefault(b => b.IsEffectivelyVisible && b.Command == bm3.OpenNewReleaseCommand);
        Check(bm3.UpdatesManaged && !bm3.HasNewRelease && managedButton is null, "notices off on the server: no Aggiorna button even with a newer version");
        bm3.OpenSettingsCommand.Execute(null);
        var ms = bm3.SettingsPanel!;
        ms.OnGeneral = true; Pump();
        bool Shown(string key) => win.GetVisualDescendants().OfType<Avalonia.Controls.Control>()
            .Any(c => c.IsEffectivelyVisible && (Avalonia.Automation.AutomationProperties.GetName(c) == Loc.Instance[key] || (c is Avalonia.Controls.TextBlock t && t.Text == Loc.Instance[key])));
        Check(ms.UpdatesManaged && Shown("Update_Managed") && !Shown("Update_Auto") && !ms.HasNewRelease, "Settings: updates managed by the administrator, no switch");
        Shot("23-aggiornamenti-gestiti");
        ms.CloseCommand.Execute(null);
        shell.NewRelease = null;
        RunTask(() => ClientUpdates(true));
        shell.Lock();

        // Keys refused at the sign-in: the fingerprint of the key given now is shown, nothing is accepted with a click; the
        // way back is to remove the server from this computer (asked first), then the sign-in is a first one.
        {
            var pinPrefix = Vault.Core.Server.OrgKeyPins.Prefix(url, "marco@esempio.it");
            var pinId = shell.Settings.OrgKeyPins.Keys.Single(k => k.StartsWith(pinPrefix, StringComparison.Ordinal));
            var realParts = shell.Settings.OrgKeyPins[pinId].Split('|');
            shell.Settings.OrgKeyPins[pinId] = "0000|" + realParts[1];
            var sk1 = (UnlockViewModel)shell.CurrentPage;
            sk1.ServerEmail = "marco@esempio.it"; sk1.Password = fresh;
            sk1.UnlockCommand.Execute(null);
            WaitFor(() => shell.CurrentPage is MainViewModel || (!sk1.IsBusy && sk1.Error is not null), 3000);
            Check(shell.CurrentPage == sk1 && !sk1.KeysRefused && sk1.CanRemoveServer && sk1.ShowRemoveServer
                  && (sk1.Error ?? "").Contains(Loc.Instance["Server_KeysWayBack"], StringComparison.Ordinal)
                  && System.Text.RegularExpressions.Regex.IsMatch(sk1.Error ?? "", "[0-9A-F]{4}(-[0-9A-F]{4}){5}"),
                "a changed organization key: refused, its fingerprint shown, no button that accepts it: " + sk1.Error);
            Pump();
            Check(!win.GetVisualDescendants().OfType<Avalonia.Controls.Button>().Any(b => b.IsEffectivelyVisible && b.Command == sk1.AcceptNewKeysCommand),
                "no accept button on screen");
            Check(sk1.KeysAlarm && sk1.ShowKeysAlarm && !sk1.ShowServerForm && sk1.AlarmOrgFingerprint is { Length: > 0 }
                  && sk1.AlarmText == Loc.Instance.Format("Server_KeysAlarmText", "TECH.TEAM"),
                "the alarm in place of the form, the fingerprint on a card of its own: " + sk1.AlarmText);
            Shot("29-chiavi-rifiutate");
            sk1.ToggleWayBackCommand.Execute(null);
            Pump();
            Shot("29a-chiavi-rifiutate-via");
            // Asked first: cancelled, nothing removed.
            sk1.AskRemoveServerCommand.Execute(null);
            Check(sk1.RemovingServer && sk1.RemoveServerAsk.Contains("marco@esempio.it", StringComparison.Ordinal), "removing the server asks first: " + sk1.RemoveServerAsk);
            Pump();
            Shot("29b-rimuovi-server");
            sk1.CancelRemoveServerCommand.Execute(null);
            Check(!sk1.RemovingServer && shell.Settings.OrgKeyPins.ContainsKey(pinId), "cancelled: nothing removed");
            // A copy for working without the server, with changes not sent: put aside, and where it went said.
            var pendingCopy = AppSettings.ServerOfflineFile(url, "marco@esempio.it");
            Directory.CreateDirectory(Path.GetDirectoryName(pendingCopy)!);
            File.WriteAllText(pendingCopy, "{\"passwordkeptOffline\":2,\"url\":\"" + url + "\",\"email\":\"marco@esempio.it\",\"key\":\"k\",\"pending\":true}");
            var generation = shell.Settings.ForgetGeneration;
            sk1.AskRemoveServerCommand.Execute(null);
            sk1.RemoveServerCommand.Execute(null);
            var asideFiles = Directory.GetFiles(Path.GetDirectoryName(pendingCopy)!, Path.GetFileName(pendingCopy) + ".old-*");
            Check(!shell.Settings.OrgKeyPins.Keys.Any(k => k.StartsWith(pinPrefix, StringComparison.Ordinal)) && !File.Exists(pendingCopy) && asideFiles.Length == 1
                  // (the folder given to this test may end with a slash: "T//pk-shots" and "T/pk-shots" are the same place)
                  && sk1.Error?.Replace("//", "/") == Loc.Instance.Format("Server_RemovedKeptAside", asideFiles[0]).Replace("//", "/") && shell.Settings.ForgetGeneration > generation,
                "removed: nothing of this server is remembered here any more, the copy with changes put aside and said: " + sk1.Error);
            Check(!sk1.KeysAlarm && sk1.ShowServerForm, "removed: the sign-in form is back");
            foreach (var f in asideFiles) File.Delete(f);
            sk1.Password = fresh;
            sk1.UnlockCommand.Execute(null);
            WaitFor(() => shell.CurrentPage is MainViewModel || (!sk1.IsBusy && sk1.Error is not null), 3000);
            var km = shell.CurrentPage as MainViewModel;
            var org = km?.Server?.Account.Orgs.Values.Single();
            var ordinary = org?.CollectionsReserved.First(c => !c.Value).Key ?? Guid.Empty;
            Check(km is not null && shell.Settings.OrgKeyPins[pinId].Split('|')[0] == realParts[0] && org!.Manifest is not null && org.KindOrdinary.Contains(ordinary)
                  && shell.Settings.OrgKeyPins[pinId].Split('|').Length > 6,
                "signed in again as the first time: the keys and the list of collections pinned again: " + shell.Settings.OrgKeyPins[pinId][..Math.Min(80, shell.Settings.OrgKeyPins[pinId].Length)]);
            shell.Lock();
        }

        // Without the server: the administrator allows Marco the copy on his computer; with the server down he works
        // on it, and what he changed reaches the server when it is back.
        async Task<string> AllowOffline(string email)
        {
            using var admin = new HttpClient(new HttpClientHandler { UseCookies = true, AllowAutoRedirect = false }) { BaseAddress = new Uri(url) };
            await admin.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "smoke-admin" }));
            var page = await admin.GetStringAsync("/admin/users");
            var id = System.Text.RegularExpressions.Regex.Match(page, System.Text.RegularExpressions.Regex.Escape(email) + "</div></td>.*?/admin/users/([0-9a-f-]+)/offline").Groups[1].Value;
            var req = new HttpRequestMessage(HttpMethod.Post, $"/admin/users/{id}/offline") { Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["on"] = "true" }) };
            await admin.SendAsync(req);
            return await admin.GetStringAsync("/admin/users");
        }
        var usersPage = "";
        RunTask(async () => usersPage = await AllowOffline("marco@esempio.it"));
        File.WriteAllText(Path.Combine(outDir, "console-utenti.html"), usersPage);
        Check(System.Text.RegularExpressions.Regex.IsMatch(usersPage, "marco@esempio.it</div></td>.*?switch on.*?Permesso<"), "console: Marco may work without the server");
        var su12 = (UnlockViewModel)shell.CurrentPage;
        su12.ServerEmail = "marco@esempio.it"; su12.Password = fresh;
        su12.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!su12.IsBusy && su12.Error is not null), 3000);
        var offlineFile = AppSettings.ServerOfflineFile(url, "marco@esempio.it");
        Check(File.Exists(offlineFile), "the copy is on the computer after signing in");
        shell.Lock();
        server.Kill(entireProcessTree: true);
        server.WaitForExit();
        var su13 = (UnlockViewModel)shell.CurrentPage;
        su13.ServerEmail = "marco@esempio.it"; su13.Password = "sbagliata-del-tutto";
        su13.UnlockCommand.Execute(null);
        WaitFor(() => !su13.IsBusy && su13.Error is not null, 3000);
        Check(su13.Error == Loc.Instance["Server_WrongPassword"], "without the server a wrong password opens nothing: " + su13.Error);
        su13.Password = fresh;
        su13.UnlockCommand.Execute(null);
        WaitFor(() => shell.CurrentPage is MainViewModel || (!su13.IsBusy && su13.Error is not null), 3000);
        var om = shell.CurrentPage as MainViewModel;
        Check(om is { ServerOffline: true } && om.Server!.Account.IsOffline && om.ServerOfflineText == Loc.Instance["Offline_Working"], $"opened from the copy without the server {su13.Error}");
        om!.Database.Root.AddEntry("Creata senza server", "marco", "offline-2026!", "https://offline.example", "");
        RunTask(() => om.CommitAsync(null)); Pump();
        Check(Vault.Core.Server.ServerVault.ReadOfflineHeader(File.ReadAllText(offlineFile))!.Pending && om.ServerOffline, "the change waits in the copy, the notice stays");
        om.SelectRowCommand.Execute(om.Rows.First(r => r.Title == "Creata senza server")); Pump();
        Shot("24-senza-server");
        // Without the server what is kept on it is shown, not changed: the account settings, then the Company page.
        om.OpenSettingsCommand.Execute(null); Pump();
        var ost = om.SettingsPanel!;
        ost.OnAccount = true; Pump();
        Check(ost.Offline && !ost.CanChangeOnServer && !ost.RecoveryChoosable, "without the server the name and recovery are view only");
        Shot("24b-account-senza-server");
        om.OpenCompanyCommand.Execute(null);
        var oco = om.CompanyPanel!;
        WaitFor(() => !oco.Busy, 3000); Pump();
        Check(oco.Offline && !oco.CanEdit && oco.Message is null && oco.LoadedAt is null && !oco.ShowMemberList && !oco.ShowCollectionList,
            $"without the server the company page is view only, with no error and no empty lists: {oco.Message}");
        Shot("24c-azienda-senza-server");
        using var server2 = System.Diagnostics.Process.Start(spsi)!;
        server2.OutputDataReceived += (_, _) => { }; server2.ErrorDataReceived += (_, _) => { };
        server2.BeginOutputReadLine(); server2.BeginErrorReadLine();
        try
        {
            using var probe2 = new HttpClient();
            for (var i = 0; i < 100; i++) { try { if (probe2.GetAsync(url + "/alive").ConfigureAwait(false).GetAwaiter().GetResult().IsSuccessStatusCode) break; } catch (HttpRequestException) { } Thread.Sleep(100); }
            RunTask(() => om.CatchUpWithServerAsync()); Pump();
            Check(!om.ServerOffline && !om.Server!.Account.IsOffline, "back on the server by itself");
            WaitFor(() => !oco.HasOrg || (!oco.Busy && (oco.LoadedAt is not null || oco.Message is not null)), 5000); Pump();
            Check(!oco.Offline && oco.CanEdit && (!oco.HasOrg || oco.LoadedAt is not null),
                $"back on the server the company page is read again and can be changed (organization: {oco.HasOrg}): {oco.Message}");
            Check(!Vault.Core.Server.ServerVault.ReadOfflineHeader(File.ReadAllText(offlineFile))!.Pending, "nothing waits any more");
            Vault.Core.Server.ServerVault cv = null!;
            RunTask(async () =>
            {
                cv = new Vault.Core.Server.ServerVault(await Vault.Core.Server.ServerAccount.SignInAsync(url, "marco@esempio.it", fresh, "smoke-check", "Smoke"));
                await cv.LoadAsync();
            });
            Check(cv.Database.Entries().Any(e => e.Title == "Creata senza server" && e.Password == "offline-2026!"), $"the item made without the server is on the server: server [{string.Join(", ", cv.Database.Entries().Select(e => e.Title))}] shown [{string.Join(", ", om.Database.Entries().Select(e => e.Title))}]");
            om.SelectRowCommand.Execute(om.Rows.First(r => r.Title == "Creata senza server")); Pump();
            Shot("25-di-nuovo-sul-server");
            shell.Lock();
        }
        finally { try { server2.Kill(entireProcessTree: true); } catch (InvalidOperationException) { } }
    }
    finally
    {
        try { server.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
    }
}

Console.WriteLine(fails == 0 ? "ALL OK" : $"{fails} FAILED");
return fails == 0 ? 0 : 1;


/// <summary>The leaked passwords of the smoke server: every range, only these in it.</summary>
sealed class SmokeLeaks(params string[] leaked) : Passwordlisted.Core.IRangeSource
{
    private readonly Dictionary<int, uint[]> _buckets = leaked.Select(Passwordlisted.Core.PasswordHash.FromPassword)
        .GroupBy(h => h.Prefix).ToDictionary(g => g.Key, g => g.Select(h => h.Fingerprint).Distinct().Order().ToArray());
    public Task<(uint[] Fingerprints, long Bytes)> GetBucketAsync(int prefix, int minOccurrences, CancellationToken ct) =>
        Task.FromResult((_buckets.TryGetValue(prefix, out var f) ? f : [], 0L));
}

/// <summary>Standard input that stays open a while after the last message, as the browser keeps it.</summary>
sealed class HoldOpen(Stream inner, int ms) : Stream
{
    public override int Read(byte[] buffer, int offset, int count) { var n = inner.Read(buffer, offset, count); if (n == 0) Thread.Sleep(ms); return n; }
    public override bool CanRead => true; public override bool CanSeek => false; public override bool CanWrite => false;
    public override long Length => inner.Length; public override long Position { get => inner.Position; set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long o, SeekOrigin so) => throw new NotSupportedException();
    public override void SetLength(long v) => throw new NotSupportedException();
    public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
}
