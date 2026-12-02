import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../../core/theme/daytool_theme.dart';
import '../../data/pass_models.dart';
import '../../state/pass_controller.dart';

/// Active system keyboard (re-read whenever a PASS text field is built).
final passActiveImeProvider = FutureProvider.autoDispose<PassImeStatus>((ref) async {
  try {
    return await ref.watch(passChannelProvider).activeIme();
  } catch (_) {
    return PassImeStatus.unknown;
  }
});

/// The PASS-only selection menu: select all, cut, 30 s sensitive copy, paste and search
/// inside PASS. Android's PROCESS_TEXT entries (translate, share to other apps...) are
/// never offered, so selected text cannot be sent out of PASS from here.
Widget passContextMenu(
  BuildContext context,
  EditableTextState state, {
  required Future<void> Function(String text) copySensitive,
  void Function(String text)? onSearchInPass,
}) {
  final value = state.textEditingValue;
  final sel = value.selection;
  final selected = sel.isValid && !sel.isCollapsed ? sel.textInside(value.text) : '';
  final readOnly = state.widget.readOnly;
  final items = <ContextMenuButtonItem>[
    ContextMenuButtonItem(
      label: '全選択',
      onPressed: () => state.selectAll(SelectionChangedCause.toolbar),
    ),
    if (selected.isNotEmpty && !readOnly)
      ContextMenuButtonItem(
        label: '切り取り',
        onPressed: () {
          unawaited(copySensitive(selected).catchError((_) {}));
          state.userUpdateTextEditingValue(
            value.copyWith(
              text: sel.textBefore(value.text) + sel.textAfter(value.text),
              selection: TextSelection.collapsed(offset: sel.start),
            ),
            SelectionChangedCause.toolbar,
          );
          state.hideToolbar();
        },
      ),
    if (selected.isNotEmpty)
      ContextMenuButtonItem(
        label: 'コピー（30秒で消去）',
        onPressed: () {
          unawaited(copySensitive(selected).catchError((_) {}));
          state.hideToolbar();
        },
      ),
    if (!readOnly)
      ContextMenuButtonItem(
        label: '貼り付け',
        onPressed: () async {
          ClipboardData? data;
          try {
            data = await Clipboard.getData(Clipboard.kTextPlain);
          } catch (_) {
            return;
          }
          if (!state.mounted) return;
          final paste = data?.text ?? '';
          if (paste.isEmpty) return;
          final v = state.textEditingValue;
          final s = v.selection.isValid ? v.selection : TextSelection.collapsed(offset: v.text.length);
          state.userUpdateTextEditingValue(
            v.copyWith(
              text: s.textBefore(v.text) + paste + s.textAfter(v.text),
              selection: TextSelection.collapsed(offset: s.start + paste.length),
            ),
            SelectionChangedCause.toolbar,
          );
          state.hideToolbar();
        },
      ),
    if (selected.isNotEmpty && onSearchInPass != null)
      ContextMenuButtonItem(
        label: 'PASS内で検索',
        onPressed: () {
          onSearchInPass(selected);
          state.hideToolbar();
        },
      ),
  ];
  return AdaptiveTextSelectionToolbar.buttonItems(anchors: state.contextMenuAnchors, buttonItems: items);
}

/// Text field for everything typed in PASS with the system keyboard (metadata, `.txt` /
/// `.md` editing, search, the Japanese fallback of a protected value):
/// - personalized learning, suggestions, autocorrect, spell check and autofill are off;
/// - only a pre-installed (system-signed) keyboard may type: the header shows its name and
///   verification, and a third-party keyboard makes the field read-only;
/// - the selection menu is PASS-only ([passContextMenu]).
class PassSecureTextField extends ConsumerWidget {
  const PassSecureTextField({
    super.key,
    required this.controller,
    this.label,
    this.hint,
    this.minLines = 1,
    this.maxLines = 1,
    this.maxLength,
    this.onChanged,
    this.onSearchInPass,
    this.showImeHeader = true,
    this.readOnly = false,
    this.autofocus = false,
    this.fieldKey,
    this.focusNode,
    this.textInputAction,
    this.onSubmitted,
    this.prefixIcon,
  });

  final TextEditingController controller;
  final String? label;
  final String? hint;
  final int? minLines;
  final int? maxLines;
  final int? maxLength;
  final ValueChanged<String>? onChanged;
  final void Function(String text)? onSearchInPass;
  final bool showImeHeader;
  final bool readOnly;
  final bool autofocus;
  final Key? fieldKey;
  final FocusNode? focusNode;
  final TextInputAction? textInputAction;
  final ValueChanged<String>? onSubmitted;
  final Widget? prefixIcon;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final ime = ref.watch(passActiveImeProvider);
    final status = ime.asData?.value;
    final blocked = status != null && status.packageName.isNotEmpty && !status.allowed;
    final channel = ref.read(passChannelProvider);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        if (showImeHeader)
          Padding(
            padding: const EdgeInsets.only(bottom: 4),
            child: Row(
              children: [
                Icon(
                  blocked ? Icons.gpp_bad_outlined : Icons.verified_user_outlined,
                  size: 13,
                  color: blocked ? DaytoolColors.danger : DaytoolColors.inkMuted,
                ),
                const SizedBox(width: 4),
                Expanded(
                  child: Text(
                    status == null
                        ? 'キーボードを確認中…'
                        : blocked
                            ? '${status.label}: ${status.verification}'
                            : 'キーボード: ${status.label}（${status.verification}・学習オフ）',
                    key: const ValueKey('pass_ime_header'),
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontSize: 10.5, color: blocked ? DaytoolColors.danger : DaytoolColors.inkMuted),
                  ),
                ),
                if (blocked)
                  TextButton(
                    onPressed: () async {
                      await channel.showImePicker();
                    },
                    child: const Text('切り替える', style: TextStyle(fontSize: 11)),
                  ),
              ],
            ),
          ),
        TextField(
          key: fieldKey,
          controller: controller,
          focusNode: focusNode,
          readOnly: readOnly || blocked,
          autofocus: autofocus,
          minLines: minLines,
          maxLines: maxLines,
          maxLength: maxLength,
          onChanged: onChanged,
          onSubmitted: onSubmitted,
          textInputAction: textInputAction,
          // Hard rules for every PASS text field
          enableIMEPersonalizedLearning: false,
          enableSuggestions: false,
          autocorrect: false,
          autofillHints: null,
          enableInteractiveSelection: true,
          smartDashesType: SmartDashesType.disabled,
          smartQuotesType: SmartQuotesType.disabled,
          spellCheckConfiguration: const SpellCheckConfiguration.disabled(),
          contextMenuBuilder: (context, state) => passContextMenu(
            context,
            state,
            copySensitive: channel.copySensitiveText,
            onSearchInPass: onSearchInPass,
          ),
          decoration: InputDecoration(labelText: label, hintText: hint, prefixIcon: prefixIcon, counterText: maxLength == null ? null : ''),
        ),
      ],
    );
  }
}
