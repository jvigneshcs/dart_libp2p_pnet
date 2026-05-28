import 'dart:async';
import 'dart:collection';
import 'dart:typed_data';

import 'pnet_byte_conn.dart';

/// In-memory full-duplex connection pair for tests (`net.Pipe` equivalent).
class MemoryPnetConnPair {
  MemoryPnetConnPair._(this.endA, this.endB);

  final MemoryPnetConn endA;
  final MemoryPnetConn endB;

  static MemoryPnetConnPair create() {
    final queueAtoB = Queue<Uint8List>();
    final queueBtoA = Queue<Uint8List>();
    final waitersA = <Completer<void>>[];
    final waitersB = <Completer<void>>[];

    final a = MemoryPnetConn._(
      name: 'A',
      incoming: queueBtoA,
      outgoing: queueAtoB,
      waiters: waitersA,
      peerWaiters: waitersB,
    );
    final b = MemoryPnetConn._(
      name: 'B',
      incoming: queueAtoB,
      outgoing: queueBtoA,
      waiters: waitersB,
      peerWaiters: waitersA,
    );
    return MemoryPnetConnPair._(a, b);
  }
}

/// One end of a [MemoryPnetConnPair].
class MemoryPnetConn implements PnetByteConn {
  MemoryPnetConn._({
    required String name,
    required Queue<Uint8List> incoming,
    required Queue<Uint8List> outgoing,
    required List<Completer<void>> waiters,
    required List<Completer<void>> peerWaiters,
  })  : _name = name,
        _incoming = incoming,
        _outgoing = outgoing,
        _waiters = waiters,
        _peerWaiters = peerWaiters;

  final String _name;
  final Queue<Uint8List> _incoming;
  final Queue<Uint8List> _outgoing;
  final List<Completer<void>> _waiters;
  final List<Completer<void>> _peerWaiters;
  final Queue<Uint8List> _pushBack = Queue<Uint8List>();

  bool _closed = false;

  /// Bytes delivered to this end (for test inspection before PNET read).
  Uint8List peekIncoming({int? max}) {
    final flat = _flatten(_incoming);
    if (max == null || max >= flat.length) return flat;
    return Uint8List.fromList(flat.sublist(0, max));
  }

  @override
  bool get isClosed => _closed;

  @override
  void pushBack(Uint8List data) {
    if (data.isEmpty) return;
    _pushBack.add(Uint8List.fromList(data));
    _notifyWaiters();
  }

  @override
  Future<Uint8List> read([int? length]) async {
    _assertOpen();
    final result = BytesBuilder(copy: false);

    while (length == null || result.length < length) {
      await _waitForData();
      if (_closed && _incoming.isEmpty && _pushBack.isEmpty) break;

      final chunk = _takeBytes(
        length == null ? null : length - result.length,
      );
      if (chunk.isEmpty) {
        if (length == null) break;
        await _waitForDataOrClose();
        if (_incoming.isEmpty && _pushBack.isEmpty) break;
        continue;
      }
      result.add(chunk);
      if (length == null && _incoming.isEmpty && _pushBack.isEmpty) break;
    }

    return Uint8List.fromList(result.takeBytes());
  }

  @override
  Future<void> write(Uint8List data) async {
    _assertOpen();
    if (data.isEmpty) return;
    _outgoing.add(Uint8List.fromList(data));
    _notifyPeer();
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    _notifyWaiters();
    _notifyPeer();
  }

  void _assertOpen() {
    if (_closed) throw StateError('MemoryPnetConn $_name is closed');
  }

  Future<void> _waitForData() async {
    if (_hasData) return;
    final c = Completer<void>();
    _waiters.add(c);
    await c.future;
  }

  Future<void> _waitForDataOrClose() async {
    if (_hasData || _closed) return;
    final c = Completer<void>();
    _waiters.add(c);
    await c.future;
  }

  bool get _hasData => _pushBack.isNotEmpty || _incoming.isNotEmpty;

  void _notifyWaiters() {
    final pending = List<Completer<void>>.from(_waiters);
    _waiters.clear();
    for (final c in pending) {
      if (!c.isCompleted) c.complete();
    }
  }

  void _notifyPeer() {
    final pending = List<Completer<void>>.from(_peerWaiters);
    _peerWaiters.clear();
    for (final c in pending) {
      if (!c.isCompleted) c.complete();
    }
  }

  Uint8List _takeBytes(int? max) {
    if (_pushBack.isNotEmpty) {
      return _takeFromQueue(_pushBack, max);
    }
    if (_incoming.isNotEmpty) {
      return _takeFromQueue(_incoming, max);
    }
    return Uint8List(0);
  }

  Uint8List _takeFromQueue(Queue<Uint8List> queue, int? max) {
    if (max == null || max <= 0) {
      return _drainQueue(queue);
    }
    final out = BytesBuilder(copy: false);
    while (out.length < max && queue.isNotEmpty) {
      final chunk = queue.first;
      final need = max - out.length;
      if (chunk.length <= need) {
        queue.removeFirst();
        out.add(chunk);
      } else {
        out.add(chunk.sublist(0, need));
        queue.removeFirst();
        queue.addFirst(chunk.sublist(need));
        break;
      }
    }
    return Uint8List.fromList(out.takeBytes());
  }

  Uint8List _drainQueue(Queue<Uint8List> queue) {
    final out = BytesBuilder(copy: false);
    while (queue.isNotEmpty) {
      out.add(queue.removeFirst());
    }
    return Uint8List.fromList(out.takeBytes());
  }

  Uint8List _flatten(Queue<Uint8List> queue) {
    final out = BytesBuilder(copy: false);
    for (final c in queue) {
      out.add(c);
    }
    return Uint8List.fromList(out.takeBytes());
  }
}
