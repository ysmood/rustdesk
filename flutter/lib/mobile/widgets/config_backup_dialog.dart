import 'dart:io';

import 'package:flutter/material.dart';
import 'package:get/get.dart';
import 'package:path_provider/path_provider.dart';

import '../../common.dart';
import '../../common/widgets/dialog.dart';
import '../../consts.dart';
import '../../models/platform_model.dart';

// The export and import channels only copy files to and from the app's own
// files directory, and reject a path that goes through a symlink, which the
// one path_provider returns does (/data/user/0 -> /data/data).
Future<String> _filesDir() async =>
    (await getApplicationSupportDirectory()).resolveSymbolicLinks();

/// Returns whether a file was saved; false when the user dismissed the picker.
Future<bool> _exportConfig(String password) async {
  final appName = bind.mainGetAppNameSync().toLowerCase();
  final date = DateTime.now().toIso8601String().substring(0, 10);
  final file = File('${await _filesDir()}/$appName-config-$date.tar.enc');
  try {
    final err =
        await bind.mainExportConfig(password: password, path: file.path);
    if (err.isNotEmpty) throw err;
    return await gFFI
        .invokeMethod(AndroidChannel.kExportFile, {'path': file.path});
  } finally {
    if (await file.exists()) await file.delete();
  }
}

void showExportConfigDialog() {
  final p0 = TextEditingController();
  final p1 = TextEditingController();
  var errMsg0 = '';
  var errMsg1 = '';
  var isInProgress = false;

  gFFI.dialogManager.show((setState, close, context) {
    submit() async {
      if (isInProgress) return;
      final password = p0.text;
      setState(() {
        errMsg0 = password.isEmpty ? translate('Empty Password') : '';
        errMsg1 = password.isNotEmpty && p1.text != password
            ? translate('The confirmation is not identical.')
            : '';
        isInProgress = errMsg0.isEmpty && errMsg1.isEmpty;
      });
      if (!isInProgress) return;
      try {
        final saved = await _exportConfig(password);
        close();
        if (saved) showToast(translate('Successful'));
      } catch (e) {
        debugPrint('Failed to export config: $e');
        setState(() {
          isInProgress = false;
          errMsg0 = '${translate('Failed')}: $e';
        });
      }
    }

    return CustomAlertDialog(
      title: Text(translate('Export config')),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(translate('export-config-tip')).paddingOnly(bottom: 8),
          PasswordWidget(
            controller: p0,
            title: 'Password',
            errorText: errMsg0.isEmpty ? null : errMsg0,
          ),
          PasswordWidget(
            controller: p1,
            title: 'Confirmation',
            autoFocus: false,
            errorText: errMsg1.isEmpty ? null : errMsg1,
          ),
          if (isInProgress) const LinearProgressIndicator().paddingOnly(top: 8),
        ],
      ),
      actions: [
        dialogButton('Cancel',
            onPressed: isInProgress ? null : close, isOutline: true),
        dialogButton('Export', onPressed: isInProgress ? null : submit),
      ],
      onSubmit: submit,
      onCancel: isInProgress ? null : close,
    );
  });
}

/// Lets the user pick a backup, then asks for its password and restores it.
Future<void> showImportConfigDialog() async {
  final file = File('${await _filesDir()}/config-import.tmp');
  try {
    final picked = await gFFI.invokeMethodWithResult<List<dynamic>>(
        AndroidChannel.kPickImportFiles);
    if (picked == null || picked.isEmpty) return;
    final uri = (picked.first as Map<dynamic, dynamic>)['uri'] as String?;
    await gFFI.invokeMethod(AndroidChannel.kImportFile,
        {'uri': uri, 'path': file.path, 'overwrite': true});
    await _showImportPasswordDialog(file.path);
  } catch (e) {
    debugPrint('Failed to import config: $e');
    showToast(translate('Failed'));
  } finally {
    if (await file.exists()) await file.delete();
  }
}

Future<void> _showImportPasswordDialog(String path) {
  final p0 = TextEditingController();
  var errMsg = '';
  var isInProgress = false;

  return gFFI.dialogManager.show((setState, close, context) {
    submit() async {
      if (isInProgress) return;
      final password = p0.text;
      setState(() {
        errMsg = password.isEmpty ? translate('Empty Password') : '';
        isInProgress = errMsg.isEmpty;
      });
      if (!isInProgress) return;
      final err = await bind.mainImportConfig(password: password, path: path);
      if (err.isNotEmpty) {
        setState(() {
          isInProgress = false;
          errMsg = '${translate('Failed')}: $err';
        });
        return;
      }
      // The process ends here, so nothing after the restart call runs.
      await File(path).delete();
      await gFFI.invokeMethod(AndroidChannel.kRestartApp);
    }

    return CustomAlertDialog(
      title: Text(translate('Import config')),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(translate('import-config-tip')).paddingOnly(bottom: 8),
          PasswordWidget(
            controller: p0,
            title: 'Password',
            errorText: errMsg.isEmpty ? null : errMsg,
          ),
          if (isInProgress) const LinearProgressIndicator().paddingOnly(top: 8),
        ],
      ),
      actions: [
        dialogButton('Cancel',
            onPressed: isInProgress ? null : close, isOutline: true),
        dialogButton('OK', onPressed: isInProgress ? null : submit),
      ],
      onSubmit: submit,
      onCancel: isInProgress ? null : close,
    );
  });
}
