// Was ist neu? – neueste Version oben. Text sehen alle Nutzer (Seite /neu), darum verständlich und ohne interne Details.
export const CHANGELOG = [
  { v: '2.16.0', date: '10.12.2026', items: [
    'Mail-Programm am PC: Die Spalten „Ordner“ und „Mail-Liste“ lassen sich mit der Maus breiter oder schmaler ziehen (an der Trennlinie anfassen). Jedes Gerät merkt sich die Breite; Doppelklick auf die Trennlinie stellt die Standardbreite wieder her.',
    'Die Ordner-Spalte ist von Haus aus etwas breiter, damit lange Ordnernamen besser hineinpassen.'
  ] },
  { v: '2.15.2', date: '10.12.2026', items: [
    'Verbindungsfehler zum Postfach werden jetzt verständlich erklärt (z. B. „Server antwortet nicht rechtzeitig“, „Server gibt es nicht“, „Passwort abgelehnt“) – mit den richtigen Server-Daten für T-Online, GMX, WEB.DE, Gmail, Outlook.com, IONOS und Strato. Auch beim „Speichern & testen“ steht jetzt der genaue Grund statt immer „Benutzer oder Passwort falsch“.'
  ] },
  { v: '2.15.1', date: '10.12.2026', items: [
    'Rechnungen ohne erkanntes Datum: Postwart sucht das Rechnungsdatum jetzt zusätzlich selbst im PDF (z. B. hinter „Rechnungsdatum“) und fragt sonst die KI noch einmal. Schon vorhandene Rechnungen „ohne Datum“ werden beim nächsten Durchlauf nachträglich datiert – alte (z. B. von 2022) wandern dann nach „Jahr abgeschlossen“.'
  ] },
  { v: '2.15.0', date: '10.12.2026', items: [
    'Mail-Programm: Ordner mit Unterordnern (z. B. Immobilien › Objekt) lassen sich auf- und zuklappen. Das merkt sich jedes Gerät; zugeklappt zeigt die Zahl alle Ungelesenen darunter.',
    'Rechnungen → Absender zuordnen: Klick auf den Absender zeigt alle seine Rechnungen – auch „Ohne Beleg“ und „Jahr abgeschlossen“, die vorher in keinem Reiter auftauchten. „Neueste“ ist das Datum der letzten Rechnung.',
    'Rechnungen: Link „Mail öffnen“ je Rechnung, um die Original-Mail zu prüfen.'
  ] },
  { v: '2.14.0', date: '10.12.2026', items: [
    'Ordner-Ort wählbar: unter „Sortiert“, direkt unter dem Posteingang oder auf oberster Ebene (Einstellungen → Ordner). Beim Wechsel ziehen die Ordner samt Mails mit um.',
    'Neue Ordner: Anfragen, Angebote an mich (Werbung, Kaltakquise), Software und Lizenzen, Immobilien, Zu klären, Alte Status-Mails.',
    'Immobilien: eigene Objekte mit Unterordnern (Abrechnungen, Rechnungen, Versicherungen, Verträge, Steuern und Ämter, Schriftverkehr). Postwart erkennt das Objekt an Anschrift, Absender und Stichwörtern.',
    'Echte Anfragen (Kontaktformular, Kunden, Leute, denen du schon geschrieben hast) werden von Werbung getrennt – im Zweifel gilt eine Mail als Anfrage. Neue Seite „Anfragen“ mit allem, was noch offen ist.',
    '„Postwart fragt“: Ist sich Postwart unsicher, landet die Mail in „Zu klären“. Du entscheidest mit einem Klick, Postwart merkt es sich.',
    'Status-Mails: Passiert etwas Wichtiges (Auftrag, Anfrage, Kontaktformular, Reklamation, Frage, Paperless), legt Postwart eine Übersicht in den Posteingang. Gelesen und erledigt wandert sie nach „Alte Status-Mails“.',
    'Paperless: PDFs aus Immobilien-Mails (z. B. Versicherungen, Abrechnungen) werden geprüft, neu geschrieben und in den Paperless-Eingang gelegt. Nie Gewerbliches, nie PDFs mit Skripten.'
  ] },
  { v: '2.13.1', date: '10.12.2026', items: [
    'Versionsnummer oben neben „Postwart“, Hinweis „Update verfügbar“ und diese Seite „Was ist neu“.',
    'Behoben: Seit 2.10 wurden keine neuen Versionen mehr ausgeliefert (die Sicherheitsprüfung des Grund-Images schlug wegen eines nicht benötigten Programmteils an). Dieser Teil ist jetzt entfernt – Updates kommen wieder an.'
  ] },
  { v: '2.13.0', date: '08.12.2026', items: ['Rechnungen: Liste „Absender zuordnen“ – Rechnungsabsender, die Postwart nicht sicher als privat oder geschäftlich erkennt, ordnest du dort einmal von Hand zu.'] },
  { v: '2.12.0', date: '08.12.2026', items: ['Art des Postfachs (privat, gemischt, gewerblich) unter Einstellungen → Postfächer – hilft bei Rechnungen und beim Sortieren.', 'Eigene Merkmale für Rechnungen: Stichwörter und Absender für geschäftlich bzw. privat.'] },
  { v: '2.11.0', date: '08.12.2026', items: ['Erst nach dem Lesen einsortieren (z. B. Kundenanfragen), je Ordner oder je Absender antrainierbar. Kontaktformular-Mails werden besser erkannt.'] },
  { v: '2.10.0', date: '08.12.2026', items: ['Rechnungen getrennt nach geschäftlich und privat, private nach Monat abgelegt, „Doch geschäftlich“ zum Korrigieren.'] },
  { v: '2.9.1', date: '30.11.2026', items: ['Sicherheitsprüfung: Weiterleitungen und Lexware-Adresse abgesichert.'] },
  { v: '2.9.0', date: '21.11.2026', items: ['Zwei-Faktor: höchstens 10 falsche Codes, dann 24 Stunden Sperre.'] },
  { v: '2.8.0', date: '19.11.2026', items: ['Mehrere KI-Server (z. B. zusätzlich der eigene PC) – Mails werden auf alle verteilt.'] },
  { v: '2.7.0', date: '18.11.2026', items: ['Nach „ist harmlos“: Rückfrage, ob weitere Mails desselben Absenders auch harmlos sind.'] },
  { v: '2.6.0', date: '18.11.2026', items: ['„Ist harmlos“ ordnet die Mail sofort richtig ein.'] },
  { v: '2.5.0', date: '18.11.2026', items: ['Anleitung für die Zwei-Faktor-Anmeldung am Handy.'] },
  { v: '2.4.0', date: '18.11.2026', items: ['Hell/Dunkel-Umschalter, übersichtlichere Einstellungen.'] },
  { v: '2.3.0', date: '18.11.2026', items: ['Handy und Tablet zeigen nur die letzten 14 Tage (einstellbar).'] },
  { v: '2.2.0', date: '18.11.2026', items: ['Mail-Programm im Browser als Startseite.'] },
  { v: '2.1.0', date: '18.11.2026', items: ['Neuer Name: Postwart. Passwörter mit getrenntem Schlüssel verschlüsselt.'] },
  { v: '2.0.0', date: '18.11.2026', items: ['Mehrere Nutzer, Zwei-Faktor-Pflicht, Webmail, Zugriff von außen, Angriffsschutz.'] }
]
