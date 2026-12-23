package smux

import "sync/atomic"

const receiveChunkOverhead = 256

type receiveChunk struct {
	next     *receiveChunk
	storage  *[]byte
	unread   []byte
	overhead int
}

func (chunk *receiveChunk) release() int {
	credit := len(chunk.unread) + chunk.overhead
	// This storage came from the same allocator and retains its allocation size.
	_ = defaultAllocator.Put(chunk.storage)
	return credit
}

func (s *stream) pushBytes(storage *[]byte) {
	chunk := &receiveChunk{
		storage:  storage,
		unread:   *storage,
		overhead: receiveChunkOverhead + cap(*storage) - len(*storage),
	}
	s.bufferLock.Lock()
	defer s.bufferLock.Unlock()
	atomic.AddInt32(&s.sess.bucket, -int32(len(chunk.unread)+chunk.overhead))
	if s.last == nil {
		s.first = chunk
	} else {
		s.last.next = chunk
	}
	s.last = chunk
}

func (s *stream) popChunkLocked() *receiveChunk {
	chunk := s.first
	if chunk != nil {
		s.first = chunk.next
		chunk.next = nil
		if s.first == nil {
			s.last = nil
		}
	}
	return chunk
}

func (chunk *receiveChunk) consumePrefix(size int) {
	chunk.unread = chunk.unread[size:]
	if capacity := cap(*chunk.storage); capacity > receiveChunkOverhead && len(chunk.unread) <= capacity/2 {
		smaller := defaultAllocator.Get(len(chunk.unread))
		copy(*smaller, chunk.unread)
		_ = defaultAllocator.Put(chunk.storage) // same allocator and original size
		chunk.storage = smaller
		chunk.unread = *smaller
	}
}

func (s *stream) readChunkLocked(dst []byte) (read, credit int) {
	chunk := s.first
	read = copy(dst, chunk.unread)
	if read == len(chunk.unread) {
		return read, s.popChunkLocked().release()
	}
	chunk.consumePrefix(read)
	return read, read
}

func (s *stream) finishTransfer(chunk *receiveChunk, written int) (credit int, notify uint32) {
	s.bufferLock.Lock()
	defer s.bufferLock.Unlock()
	s.transferring = false
	if s.transferDone != nil {
		close(s.transferDone)
		s.transferDone = nil
	}
	select {
	case <-s.die:
		return chunk.release(), 0
	case <-s.sess.die:
		return chunk.release(), 0
	default:
	}
	notify = s.recordReadLocked(written)
	if written == len(chunk.unread) {
		return chunk.release(), notify
	}
	chunk.consumePrefix(written)
	chunk.next = s.first
	s.first = chunk
	if s.last == nil {
		s.last = chunk
	}
	s.wakeupReader()
	return written, notify
}

func (s *stream) recycleTokens() {
	s.bufferLock.Lock()
	defer s.bufferLock.Unlock()
	for s.first != nil {
		s.sess.returnTokens(s.popChunkLocked().release())
	}
}
