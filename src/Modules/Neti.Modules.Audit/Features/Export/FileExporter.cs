using System.Globalization;
using System.Text.Json;

namespace Neti.Modules.Audit;

/// <summary>JSON Lines, rotated by size; rotated files are named with their rotation time and pruned to RetainedFiles.</summary>
internal sealed class FileExporter(FileExportOptions options, TimeProvider time) : IAuditExporter {
    private static readonly byte[] NewLine = "\n"u8.ToArray();
    private FileStream? _file;

    public string Destination => $"file://{Path.GetFullPath(options.Path)}";

    public async Task<string?> SendAsync(IReadOnlyList<ExportedAuditEvent> batch, CancellationToken cancellationToken) {
        var lines = batch.Select(e => JsonSerializer.SerializeToUtf8Bytes(e, AuditExportJsonContext.Default.ExportedAuditEvent)).ToList();
        var bytes = lines.Sum(l => (long)l.Length + 1);
        try {
            var file = Open();
            if (file.Length > 0 && file.Length + bytes > options.MaxFileBytes) {
                file = Rotate();
            }
            foreach (var line in lines) {
                await file.WriteAsync(line, cancellationToken).ConfigureAwait(false);
                await file.WriteAsync(NewLine, cancellationToken).ConfigureAwait(false);
            }
            await file.FlushAsync(cancellationToken).ConfigureAwait(false);
            if (options.FlushToDisk) {
#pragma warning disable CA1849 // fsync has no asynchronous form.
                file.Flush(flushToDisk: true);
#pragma warning restore CA1849
            }
            return null;
        } catch {
            await CloseAsync().ConfigureAwait(false);
            throw;
        }
    }

    public ValueTask DisposeAsync() => CloseAsync();

    private FileStream Open() {
        if (_file is not null) {
            return _file;
        }
        var directory = Path.GetDirectoryName(Path.GetFullPath(options.Path))!;
        Directory.CreateDirectory(directory);
        var fileOptions = new FileStreamOptions {
            Mode = FileMode.Append,
            Access = FileAccess.Write,
            Share = FileShare.Read,
        };
        if (!OperatingSystem.IsWindows()) {
            fileOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }
        return _file = new FileStream(options.Path, fileOptions);
    }

    private FileStream Rotate() {
        _file!.Dispose();
        _file = null;
        var full = Path.GetFullPath(options.Path);
        var stamp = time.GetUtcNow().ToString("yyyyMMdd'T'HHmmssfff'Z'", CultureInfo.InvariantCulture);
        var rotated = Path.Combine(Path.GetDirectoryName(full)!,
            $"{Path.GetFileNameWithoutExtension(full)}-{stamp}{Path.GetExtension(full)}");
        File.Move(full, rotated);
        Prune(full);
        return Open();
    }

    private void Prune(string full) {
        var directory = Path.GetDirectoryName(full)!;
        var pattern = $"{Path.GetFileNameWithoutExtension(full)}-*{Path.GetExtension(full)}";
        foreach (var old in Directory.GetFiles(directory, pattern).Order(StringComparer.Ordinal).SkipLast(options.RetainedFiles)) {
            File.Delete(old);
        }
    }

    private async ValueTask CloseAsync() {
        if (_file is not null) {
            await _file.DisposeAsync().ConfigureAwait(false);
            _file = null;
        }
    }
}
