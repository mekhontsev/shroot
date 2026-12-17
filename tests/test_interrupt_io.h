#ifndef MD_TEST_INTERRUPT_IO_H
#define MD_TEST_INTERRUPT_IO_H
/* Interrupt the next matching call on this thread only. Background fixture
 * workers may be using the same descriptor or an unrelated event source. */
extern _Thread_local int test_interrupt_read,test_interrupt_write;
#endif
