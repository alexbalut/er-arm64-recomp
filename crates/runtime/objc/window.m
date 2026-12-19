#import <Cocoa/Cocoa.h>
#include <stdio.h>

// er_open_window opens one AppKit window on the main thread.
// seconds == 0: order the window front, pump one turn of the run loop, and
//   close it. Returns 0 when the window was visible.
// seconds > 0: run the event loop for that many seconds.
// seconds < 0: run until the window closes.
//
// releasedWhenClosed stays NO. ARC owns the window; the default YES releases
// it inside -close and then ARC releases it again on the way out.
int er_open_window(const char *title, int width, int height, int seconds) {
    @autoreleasepool {
        @try {
            if (width <= 0) width = 960;
            if (height <= 0) height = 540;

            [NSApplication sharedApplication];
            [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

            NSRect frame = NSMakeRect(120, 120, width, height);
            NSUInteger style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                               NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable;
            NSWindow *window = [[NSWindow alloc] initWithContentRect:frame
                                                            styleMask:style
                                                              backing:NSBackingStoreBuffered
                                                                defer:NO];
            [window setReleasedWhenClosed:NO];
            NSString *text = title ? [NSString stringWithUTF8String:title] : @"er-window";
            if (text == nil) text = @"er-window";
            [window setTitle:text];
            [window setBackgroundColor:[NSColor colorWithCalibratedRed:0.12
                                                                  green:0.14
                                                                   blue:0.18
                                                                  alpha:1.0]];
            [window makeKeyAndOrderFront:nil];
            [window orderFrontRegardless];
            [window display];
            if (seconds != 0) {
                [NSApp activateIgnoringOtherApps:YES];
            }

            if (seconds == 0) {
                [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
                NSEvent *event = [NSApp nextEventMatchingMask:NSEventMaskAny
                                                     untilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]
                                                        inMode:NSDefaultRunLoopMode
                                                       dequeue:YES];
                if (event != nil) [NSApp sendEvent:event];
                int visible = [window isVisible] ? 1 : 0;
                [window orderOut:nil];
                [window close];
                return visible ? 0 : 1;
            }

            NSDate *until = seconds < 0 ? [NSDate distantFuture]
                                        : [NSDate dateWithTimeIntervalSinceNow:seconds];
            while ([window isVisible]) {
                if (seconds > 0 && [until timeIntervalSinceNow] <= 0) break;
                NSDate *slice = [NSDate dateWithTimeIntervalSinceNow:0.05];
                if (seconds > 0 && [slice compare:until] == NSOrderedDescending) slice = until;
                NSEvent *event = [NSApp nextEventMatchingMask:NSEventMaskAny
                                                     untilDate:slice
                                                        inMode:NSDefaultRunLoopMode
                                                       dequeue:YES];
                if (event != nil) {
                    if ([event type] == NSEventTypeKeyDown && [event keyCode] == 53) break;
                    [NSApp sendEvent:event];
                }
            }
            if ([window isVisible]) {
                [window orderOut:nil];
                [window close];
            }
            return 0;
        } @catch (NSException *ex) {
            const char *reason = [[ex reason] UTF8String];
            fprintf(stderr, "window server exception: %s\n", reason ? reason : "unknown");
            return 2;
        }
    }
}
