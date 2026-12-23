namespace Neti.Modules.Gateway;

/// <summary>
/// Stops reading a server's answer once one message passes the limit, before it can exhaust this node's memory. Event
/// streams are measured per event, because they stay open and carry many.
/// </summary>
internal sealed class ResponseLimitHandler(HttpMessageHandler inner, long limit) : DelegatingHandler(inner) {
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        var perEvent = response.Content.Headers.ContentType?.MediaType == "text/event-stream";
        var body = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        var limited = new StreamContent(new LimitedStream(body, limit, perEvent));
        foreach (var header in response.Content.Headers) {
            limited.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }
        response.Content = limited;
        return response;
    }

    private sealed class LimitedStream(Stream body, long limit, bool perEvent) : Stream {
        private long _size;
        private bool _lineHasContent;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) {
            var read = await body.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            Count(buffer.Span[..read]);
            return read;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) {
            var read = body.Read(buffer, offset, count);
            Count(buffer.AsSpan(offset, read));
            return read;
        }

        public override void Flush() { }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing) {
            if (disposing) {
                body.Dispose();
            }
            base.Dispose(disposing);
        }

        private void Count(ReadOnlySpan<byte> data) {
            while (perEvent && data.IndexOf((byte)'\n') is >= 0 and var end) {
                Add(end);
                _lineHasContent |= data[..end].ContainsAnyExcept((byte)'\r');
                if (!_lineHasContent) {
                    _size = 0;
                }
                _lineHasContent = false;
                data = data[(end + 1)..];
            }
            Add(data.Length);
            _lineHasContent |= data.ContainsAnyExcept((byte)'\r');
        }

        private void Add(int bytes) {
            _size += bytes;
            if (_size > limit) {
                throw new AnswerTooLargeException();
            }
        }
    }
}

/// <summary>The server's answer passed the size limit, so it was abandoned part way.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1032:Implement standard exception constructors", Justification = "Internal signal.")]
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1064:Exceptions should be public", Justification = "Never leaves the module.")]
internal sealed class AnswerTooLargeException() : Exception("The server's answer is larger than Neti accepts.");

/// <summary>The call never reached the tool: the server couldn't be reached, or refused the request before running it.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1032:Implement standard exception constructors", Justification = "Internal signal.")]
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1064:Exceptions should be public", Justification = "Never leaves the module.")]
internal sealed class CallNotRunException(Exception cause) : Exception(cause.Message, cause);
