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
      onPressed: () {
        if (!state.mounted) return;
        state.selectAll(SelectionChangedCause.toolbar);
      },
    ),
    if (selected.isNotEmpty && !readOnly)
      ContextMenuButtonItem(
        label: '切り取り',
        onPressed: () {
          if (!state.mounted || state.widget.readOnly) return;
          final v = state.textEditingValue;
          final s = v.selection;
          if (!s.isValid || s.isCollapsed) return;
          final cut = s.textInside(v.text);
          if (cut.isEmpty) return;
          unawaited(copySensitive(cut).catchError((_) {}));
          state.userUpdateTextEditingValue(
            v.copyWith(
              text: s.textBefore(v.text) + s.textAfter(v.text),
              selection: TextSelection.collapsed(offset: s.start),
              composing: TextRange.empty,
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
          if (!state.mounted) return;
          final v = state.textEditingValue;
          final s = v.selection;
          final copied = s.isValid && !s.isCollapsed ? s.textInside(v.text) : selected;
          if (copied.isNotEmpty) unawaited(copySensitive(copied).catchError((_) {}));
          state.hideToolbar();
        },
      ),
    if (!readOnly)
      ContextMenuButtonItem(
        label: '貼り付け',
        onPressed: () async {
          if (!state.mounted || state.widget.readOnly) return;
          ClipboardData? data;
          try {
            data = await Clipboard.getData(Clipboard.kTextPlain);
          } catch (_) {
            return;
          }
          if (!state.mounted || state.widget.readOnly) return;
          final paste = data?.text ?? '';
          if (paste.isEmpty) return;
          final v = state.textEditingValue;
          final s = v.selection.isValid ? v.selection : TextSelection.collapsed(offset: v.text.length);
          state.userUpdateTextEditingValue(
            v.copyWith(
              text: s.textBefore(v.text) + paste + s.textAfter(v.text),
              selection: TextSelection.collapsed(offset: s.start + paste.length),
              composing: TextRange.empty,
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
          if (!state.mounted) return;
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
class PassSecureTextField extends ConsumerStatefulWidget {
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
  ConsumerState<PassSecureTextField> createState() => _PassSecureTextFieldState();
}

class _PassSecureTextFieldState extends ConsumerState<PassSecureTextField> with WidgetsBindingObserver {
  FocusNode? _ownedFocusNode;
  DateTime _lastImeCheck = DateTime.fromMillisecondsSinceEpoch(0);

  FocusNode get _focusNode => widget.focusNode ?? (_ownedFocusNode ??= FocusNode());

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _focusNode.addListener(_onFocusChanged);
  }

  @override
  void didUpdateWidget(covariant PassSecureTextField oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.focusNode != widget.focusNode) {
      (oldWidget.focusNode ?? _ownedFocusNode)?.removeListener(_onFocusChanged);
      if (widget.focusNode != null) {
        _ownedFocusNode?.dispose();
        _ownedFocusNode = null;
      }
      _focusNode.addListener(_onFocusChanged);
    }
  }

  void _onFocusChanged() {
    if (_focusNode.hasFocus && mounted) {
      _recheckIme();
    }
  }

  void _recheckIme({bool throttled = false}) {
    if (!mounted) return;
    final now = DateTime.now();
    if (throttled && now.difference(_lastImeCheck) < const Duration(milliseconds: 250)) {
      return;
    }
    _lastImeCheck = now;
    ref.invalidate(passActiveImeProvider);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && mounted) {
      _recheckIme();
    }
  }

  @override
  void dispose() {
    (widget.focusNode ?? _ownedFocusNode)?.removeListener(_onFocusChanged);
    _ownedFocusNode?.dispose();
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final ime = ref.watch(passActiveImeProvider);
    final status = (!ime.hasError && ime.hasValue) ? ime.value : null;
    final blocked = status == null || !status.allowed;
    final showSwitch = status != null && !status.allowed;
    final channel = ref.read(passChannelProvider);
    final verification = status?.verification ?? '';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        if (widget.showImeHeader || showSwitch)
          Padding(
            padding: const EdgeInsets.only(bottom: 4),
            child: Wrap(
              crossAxisAlignment: WrapCrossAlignment.center,
              spacing: 4,
              runSpacing: 2,
              children: [
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(
                      showSwitch ? Icons.gpp_bad_outlined : Icons.verified_user_outlined,
                      size: 13,
                      color: showSwitch ? DaytoolColors.danger : DaytoolColors.inkMuted,
                    ),
                    const SizedBox(width: 4),
                    Flexible(
                      child: Text(
                        status == null
                            ? 'キーボードを確認中…'
                            : showSwitch
                                ? (verification.isEmpty ? '${status.label}: 安全確認できないため入力できません' : '${status.label}: $verification')
                                : 'キーボード: ${status.label}（$verification・学習オフ）',
                        key: const ValueKey('pass_ime_header'),
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 10.5, color: showSwitch ? DaytoolColors.danger : DaytoolColors.inkMuted),
                      ),
                    ),
                  ],
                ),
                if (showSwitch)
                  TextButton(
                    style: TextButton.styleFrom(
                      visualDensity: VisualDensity.compact,
                      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                      minimumSize: Size.zero,
                      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                    ),
                    onPressed: () async {
                      try {
                        await channel.showImePicker();
                      } catch (_) {}
                      if (mounted) _recheckIme();
                    },
                    child: const Text('切り替える', style: TextStyle(fontSize: 11)),
                  ),
              ],
            ),
          ),
        TextField(
          key: widget.fieldKey,
          controller: widget.controller,
          focusNode: _focusNode,
          readOnly: widget.readOnly || blocked,
          autofocus: widget.autofocus,
          minLines: widget.minLines,
          maxLines: widget.maxLines,
          maxLength: widget.maxLength,
          onChanged: (v) {
            _recheckIme(throttled: true);
            widget.onChanged?.call(v);
          },
          onSubmitted: widget.onSubmitted,
          onTap: _recheckIme,
          textInputAction: widget.textInputAction,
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
            onSearchInPass: widget.onSearchInPass,
          ),
          decoration: InputDecoration(
            labelText: widget.label,
            hintText: widget.hint,
            prefixIcon: widget.prefixIcon,
            counterText: widget.maxLength == null ? null : '',
          ),
        ),
      ],
    );
  }
}
